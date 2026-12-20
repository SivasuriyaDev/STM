import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseGitHubTargetUrl,
  isSafePublicHttpUrl,
  detectMediaFormatFromUrl,
  inferCategoryFromText,
  parseM3uPlaylist,
  parseJsonMediaCatalog,
  selectCandidateRepoFiles,
  deriveScraperConfigFromRepoFiles,
} from '../security/githubRepoIntegrator.ts';

test('parseGitHubTargetUrl accepts repo root, tree, blob, raw, and raw.githubusercontent.com links', () => {
  const repo = parseGitHubTargetUrl('https://github.com/iptv-org/iptv');
  assert.equal(repo.isValid, true);
  assert.equal(repo.kind, 'repo');
  assert.equal(repo.owner, 'iptv-org');
  assert.equal(repo.repo, 'iptv');

  const gitSuffix = parseGitHubTargetUrl('https://github.com/acme/streams.git');
  assert.equal(gitSuffix.isValid, true);
  assert.equal(gitSuffix.repo, 'streams');

  const tree = parseGitHubTargetUrl('https://github.com/acme/ott/tree/main/configs/tamil');
  assert.equal(tree.isValid, true);
  assert.equal(tree.kind, 'tree');
  assert.equal(tree.branch, 'main');
  assert.equal(tree.path, 'configs/tamil');

  const blob = parseGitHubTargetUrl('https://github.com/acme/ott/blob/main/playlist.m3u8');
  assert.equal(blob.isValid, true);
  assert.equal(blob.kind, 'file');
  assert.equal(
    blob.normalizedRawUrl,
    'https://raw.githubusercontent.com/acme/ott/main/playlist.m3u8'
  );

  const raw = parseGitHubTargetUrl('https://raw.githubusercontent.com/acme/ott/main/scraper.json');
  assert.equal(raw.isValid, true);
  assert.equal(raw.kind, 'file');
  assert.equal(raw.path, 'scraper.json');

  const issuesTab = parseGitHubTargetUrl('https://github.com/acme/ott/releases');
  assert.equal(issuesTab.isValid, true);
  assert.equal(issuesTab.kind, 'repo');
});

test('parseGitHubTargetUrl blocks non-HTTPS, credentials, traversal, and disallowed hosts', () => {
  assert.equal(parseGitHubTargetUrl('http://github.com/acme/ott').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://user:pass@github.com/acme/ott').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://github.com/acme/ott/blob/main/../secret').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://github.com/acme/ott/blob/main/%2e%2e/secret').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://evil.com/acme/ott').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://127.0.0.1/acme/ott').isValid, false);
  assert.equal(parseGitHubTargetUrl('not-a-url').isValid, false);
});

test('isSafePublicHttpUrl allows public URLs and blocks private/local/dangerous schemes', () => {
  assert.equal(isSafePublicHttpUrl('https://cdn.example-stream.tv/live/index.m3u8'), true);
  assert.equal(isSafePublicHttpUrl('http://streams.publictv.org/ch1.ts'), true);
  assert.equal(isSafePublicHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafePublicHttpUrl('http://127.0.0.1:8080/video.mp4'), false);
  assert.equal(isSafePublicHttpUrl('http://localhost/video.mp4'), false);
  assert.equal(isSafePublicHttpUrl('http://169.254.169.254/latest/meta-data/'), false);
  assert.equal(isSafePublicHttpUrl('http://10.0.0.5/stream.m3u8'), false);
  assert.equal(isSafePublicHttpUrl('http://192.168.1.1/stream.m3u8'), false);
  assert.equal(isSafePublicHttpUrl('https://user:pw@cdn.example.tv/a.mp4'), false);
});

test('detectMediaFormatFromUrl and inferCategoryFromText classify streams accurately', () => {
  assert.deepEqual(detectMediaFormatFromUrl('https://cdn.tv/live/ch.m3u8?token=1'), {
    format: 'hls',
    mediaType: 'video',
  });
  assert.deepEqual(detectMediaFormatFromUrl('https://cdn.tv/clip.mp4'), {
    format: 'mp4',
    mediaType: 'video',
  });
  assert.deepEqual(detectMediaFormatFromUrl('https://cdn.tv/live.ts'), {
    format: 'mpegts',
    mediaType: 'video',
  });
  assert.equal(inferCategoryFromText('IPL Live Sports Cricket'), 'Live & Sports');
  assert.equal(inferCategoryFromText('Anime Kids Channel'), 'Anime & Animation');
  assert.equal(inferCategoryFromText('Tamil Music Songs HD'), 'Music & Audio');
  assert.equal(inferCategoryFromText('Web Series Episode 4'), 'TV & Web Series');
});

test('parseM3uPlaylist parses valid IPTV/video entries and rejects unsafe URLs & HLS media manifests', () => {
  const m3u = [
    '#EXTM3U',
    '#EXTINF:-1 tvg-logo="https://logos.publictv.org/ch1.png" group-title="Sports",Cricket Live HD',
    'https://cdn.publictv.org/live/cricket.m3u8',
    '#EXTINF:120 group-title="Movies",Sample Movie',
    'https://cdn.publictv.org/movies/sample.mp4',
    '#EXTINF:-1 group-title="Bad",Evil Entry',
    'javascript:alert(1)',
    '#EXTINF:-1 group-title="Local",Internal',
    'http://127.0.0.1/internal.m3u8',
  ].join('\n');

  const result = parseM3uPlaylist(m3u, 'https://github.com/acme/tv', 'acme/tv');
  assert.equal(result.items.length, 2);
  assert.equal(result.skippedUnsafe, 2);
  assert.equal(result.items[0].title, 'Cricket Live HD');
  assert.equal(result.items[0].format, 'hls');
  assert.equal(result.items[0].category, 'Live & Sports');
  assert.equal(result.items[0].thumbnail, 'https://logos.publictv.org/ch1.png');
  assert.equal(result.items[1].format, 'mp4');
  assert.equal(result.items[1].duration, 120);
  assert.equal(result.items[1].durationFormatted, '2:00');

  const mediaManifest = [
    '#EXTM3U',
    '#EXT-X-VERSION:3',
    '#EXT-X-TARGETDURATION:6',
    '#EXTINF:6.0,',
    'https://cdn.publictv.org/seg0.ts',
  ].join('\n');
  assert.equal(parseM3uPlaylist(mediaManifest, 'https://github.com/acme/tv', 'acme/tv').items.length, 0);
});

test('parseJsonMediaCatalog extracts video catalogs and public site lists', () => {
  const catalogJson = JSON.stringify({
    channels: [
      {
        name: 'Tamil News Live',
        streamUrl: 'https://cdn.publicnews.org/live.m3u8',
        logo: 'https://cdn.publicnews.org/logo.png',
        group: 'News',
      },
      {
        name: 'Private',
        streamUrl: 'http://192.168.0.10/secret.mp4',
      },
    ],
  });
  const parsed = parseJsonMediaCatalog(catalogJson, 'https://github.com/acme/news', 'acme/news');
  assert.equal(parsed.items.length, 1);
  assert.equal(parsed.skippedUnsafe, 1);
  assert.equal(parsed.items[0].title, 'Tamil News Live');
  assert.equal(parsed.items[0].category, 'Live & Sports');

  const sitesJson = JSON.stringify(['https://publicmovies.org/', 'https://github.com/ignore/me']);
  const siteParsed = parseJsonMediaCatalog(sitesJson, 'https://github.com/acme/sites', 'acme/sites');
  assert.equal(siteParsed.items.length, 0);
  assert.equal(siteParsed.discoveredSites.length, 1);
  assert.equal(siteParsed.discoveredSites[0].hostname, 'publicmovies.org');
});

test('selectCandidateRepoFiles prioritizes configs, playlists, and README while skipping node_modules', () => {
  const picks = selectCandidateRepoFiles([
    'node_modules/pkg/index.js',
    'src/scraper.py',
    'playlists/tamil.m3u8',
    'scraper.config.json',
    'README.md',
    'package-lock.json',
  ]);
  assert.equal(picks[0], 'scraper.config.json');
  assert.ok(picks.includes('playlists/tamil.m3u8'));
  assert.ok(picks.includes('README.md'));
  assert.ok(!picks.some((p) => p.includes('node_modules')));
  assert.ok(!picks.includes('package-lock.json'));
});

test('deriveScraperConfigFromRepoFiles handles exact ScraperConfig and static repo auto-config safely', () => {
  const exactCfg = JSON.stringify({
    name: 'Tamil OTT Custom',
    version: '2.0.0',
    description: 'Custom rules',
    allowedDomains: ['tamildhool.tech'],
    selectors: { videoSelector: 'video source', titleSelector: 'h1.title' },
    categoryRules: [{ keyword: 'serial', category: 'TV & Web Series' }],
    timeoutMs: 7000,
  });

  const exactRes = deriveScraperConfigFromRepoFiles({
    target: {
      kind: 'file',
      owner: 'acme',
      repo: 'ott-cfg',
      path: 'scraper.json',
      canonicalUrl: 'https://github.com/acme/ott-cfg/blob/main/scraper.json',
    },
    files: [{ path: 'scraper.json', content: exactCfg }],
    allTreePaths: ['scraper.json'],
  });
  assert.equal(exactRes.detectedType, 'scraper-config');
  assert.equal(exactRes.appliedConfig?.name, 'Tamil OTT Custom');
  assert.equal(exactRes.appliedConfig?.timeoutMs, 7000);

  // Repo containing executable script + README with word "process" must NOT execute code or reject synthesized config
  const repoRes = deriveScraperConfigFromRepoFiles({
    target: {
      kind: 'repo',
      owner: 'acme',
      repo: 'tamil-streams',
      canonicalUrl: 'https://github.com/acme/tamil-streams',
    },
    repoMeta: {
      fullName: 'acme/tamil-streams',
      description: 'Tools to process tamil movie streams and live tv',
      defaultBranch: 'main',
      stars: 42,
      language: 'Python',
      topics: ['movies', 'live'],
    },
    files: [
      {
        path: 'README.md',
        content: '# Tamil Streams\nSupports HLS (.m3u8) from https://publicott.org/home',
      },
      {
        path: 'scraper.py',
        content: 'title = soup.select_one("h2.movie-title")\nvid = soup.select_one("video source")',
      },
    ],
    allTreePaths: ['README.md', 'scraper.py'],
  });
  assert.equal(repoRes.success, true);
  assert.ok(repoRes.appliedConfig, 'Should synthesize valid ScraperConfig even when repo description contains "process"');
  assert.equal(repoRes.appliedConfig?.selectors.titleSelector, 'h2.movie-title');
  assert.ok(repoRes.capabilitiesDetected.includes('HLS (.m3u8)'));
  assert.ok(repoRes.discoveredSites.some((s) => s.hostname === 'publicott.org'));
  assert.ok(repoRes.warnings.some((w) => w.includes('never executed')));
});

test('parseGitHubTargetUrl accepts *.github.io streaming playlists and blocks spoofing or HTML/JS', () => {
  const ghPages = parseGitHubTargetUrl('https://iptv-org.github.io/iptv/languages/tam.m3u');
  assert.equal(ghPages.isValid, true);
  assert.equal(ghPages.kind, 'github-pages');
  assert.equal(ghPages.allowedHost, 'iptv-org.github.io');
  assert.equal(ghPages.owner, 'iptv-org');
  assert.equal(ghPages.path, 'languages/tam.m3u');

  assert.equal(parseGitHubTargetUrl('https://evil.github.io.attacker.com/a.m3u').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://iptv-org.github.io/iptv/index.html').isValid, false);
  assert.equal(parseGitHubTargetUrl('https://iptv-org.github.io/iptv/app.js').isValid, false);
  assert.equal(parseGitHubTargetUrl('http://iptv-org.github.io/iptv/languages/tam.m3u').isValid, false);
});

test('parseM3uPlaylist splits semicolon-separated group-title tags cleanly', () => {
  const m3u = [
    '#EXTM3U',
    '#EXTINF:-1 tvg-logo="https://logos.publictv.org/c.png" group-title="Movies;Action",Cinema Action HD',
    'https://cdn.publictv.org/cinema/master.m3u8',
  ].join('\n');
  const res = parseM3uPlaylist(m3u, 'https://iptv-org.github.io/iptv/countries/in.m3u', 'iptv-org/iptv');
  assert.equal(res.items.length, 1);
  assert.equal(res.items[0].siteCategory, 'Movies');
  assert.deepEqual(res.items[0].siteCategories, ['Movies', 'Action']);
});

test('listRepoPlaylists prioritizes India/Tamil/main playlists and excludes test fixtures', async () => {
  const { listRepoPlaylists, isValidRepoPlaylistPath } = await import('../security/githubRepoIntegrator.ts');
  const list = listRepoPlaylists([
    'streams/ad.m3u',
    'streams/ae.m3u',
    'streams/in.m3u',
    'playlists/playlist_india.m3u8',
    'playlists/playlist_albania.m3u8',
    'tests/fixtures/sample.m3u',
    'node_modules/x/fake.m3u',
  ]);
  assert.equal(list.some((p) => p.path.includes('tests/')), false);
  assert.equal(list.some((p) => p.path.includes('node_modules/')), false);
  assert.ok(['streams/in.m3u', 'playlists/playlist_india.m3u8'].includes(list[0].path));
  assert.equal(isValidRepoPlaylistPath('playlists/playlist_india.m3u8'), true);
  assert.equal(isValidRepoPlaylistPath('../secret.m3u'), false);
  assert.equal(isValidRepoPlaylistPath('/abs/path.m3u'), false);
  assert.equal(isValidRepoPlaylistPath('scripts/run.js'), false);
});

test('selectCandidateRepoFiles skips tooling JSONs and prioritizes providers.json', () => {
  const picks = selectCandidateRepoFiles([
    'package.json',
    'app.json',
    'eas.json',
    'tsconfig.json',
    'providers.json',
    'README.md',
    'utils/api.ts',
    'app/(player)/player.tsx',
  ]);
  assert.equal(picks[0], 'providers.json');
  assert.ok(!picks.includes('package.json'));
  assert.ok(!picks.includes('app.json'));
  assert.ok(!picks.includes('eas.json'));
  assert.ok(!picks.includes('tsconfig.json'));
  assert.ok(picks.includes('README.md'));
});

test('deriveScraperConfigFromRepoFiles classifies template-provider mobile app repos honestly without importing embed mirrors or leaking tokens', () => {
  const fakeToken = 'eyJhbGciOiJIUzI1NiJ9.FAKEPAYLOADDATA1234567890.FAKESIGNATURE';
  const res = deriveScraperConfigFromRepoFiles({
    target: {
      kind: 'repo',
      owner: 'demo',
      repo: 'MovieApp',
      canonicalUrl: 'https://github.com/demo/MovieApp',
    },
    repoMeta: {
      fullName: 'demo/MovieApp',
      description: 'Movies and Shows',
      defaultBranch: 'master',
      stars: 10,
      language: 'TypeScript',
    },
    files: [
      {
        path: 'README.md',
        content: '# MovieApp\nBuilt with React Native, Expo, and React Native WebView.\n![Badge](https://custom-icon-badges.demolab.com/badge/download)',
      },
      {
        path: 'providers.json',
        content: JSON.stringify([
          {
            id: 'srv1',
            name: 'Server 1',
            urls: {
              movie: 'https://mirror-example.net/embed/movie/${id}',
              tv: 'https://mirror-example.net/embed/tv/${id}/${season}/${episode}',
            },
          },
        ]),
      },
      {
        path: 'utils/api.ts',
        content: `export const API_BEARER_TOKEN = "${fakeToken}";\nexport const API_URL = "https://tmdb-proxy.workers.dev/";`,
      },
    ],
    allTreePaths: ['README.md', 'package.json', 'eas.json', 'providers.json', 'utils/api.ts'],
  });

  assert.equal(res.detectedType, 'app-source-repo');
  assert.equal(res.mediaItems.length, 0);
  assert.equal(res.discoveredSites.length, 0);
  assert.equal(res.appliedConfig, undefined);
  assert.ok(res.capabilitiesDetected.includes('Template Embed Providers'));
  assert.ok(res.capabilitiesDetected.includes('WebView Embed Player'));
  assert.ok(res.warnings.some((w) => w.includes('hardcoded API/Bearer token')));
  assert.ok(!JSON.stringify(res).includes(fakeToken), 'Must never echo hardcoded tokens into analysis output');
  assert.ok(!JSON.stringify(res).includes('mirror-example.net'), 'Must never import unofficial template embed mirrors');
});
