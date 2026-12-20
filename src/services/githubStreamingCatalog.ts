export type StreamingRepoGroup = 'Tamil & India' | 'Movies & TV' | 'Sports & News' | 'Music & Kids';

export interface CuratedGitHubStreamingSource {
  id: string;
  title: string;
  repoLabel: string;
  description: string;
  group: StreamingRepoGroup;
  formatLabel: string;
  channelHint: string;
  url: string;
}

/**
 * Verified public, open-source GitHub streaming repositories and playlists.
 * Every URL is served directly from github.com, raw.githubusercontent.com, or *.github.io.
 */
export const FREE_GITHUB_STREAMING_REPOS: CuratedGitHubStreamingSource[] = [
  {
    id: 'iptv-org-tamil',
    title: 'Tamil Live TV',
    repoLabel: 'iptv-org/iptv',
    description: 'Free Tamil music, news, entertainment, and devotional live streams with logos.',
    group: 'Tamil & India',
    formatLabel: 'HLS · DASH',
    channelHint: '100+ channels',
    url: 'https://iptv-org.github.io/iptv/languages/tam.m3u',
  },
  {
    id: 'iptv-org-india',
    title: 'India Live TV',
    repoLabel: 'iptv-org/iptv',
    description: 'Regional and national Indian live TV channels grouped by genre.',
    group: 'Tamil & India',
    formatLabel: 'HLS · DASH',
    channelHint: '800+ channels',
    url: 'https://iptv-org.github.io/iptv/countries/in.m3u',
  },
  {
    id: 'free-tv-india',
    title: 'Free-TV India',
    repoLabel: 'Free-TV/IPTV',
    description: 'Curated free-to-air Indian channels maintained by the Free-TV community.',
    group: 'Tamil & India',
    formatLabel: 'HLS',
    channelHint: '40+ channels',
    url: 'https://raw.githubusercontent.com/Free-TV/IPTV/master/playlists/playlist_india.m3u8',
  },
  {
    id: 'iptv-org-movies',
    title: 'Movies Channels',
    repoLabel: 'iptv-org/iptv',
    description: 'Publicly available 24/7 movie and cinema streaming channels worldwide.',
    group: 'Movies & TV',
    formatLabel: 'HLS',
    channelHint: '770+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/movies.m3u',
  },
  {
    id: 'free-tv-global-repo',
    title: 'Free-TV Global Repo',
    repoLabel: 'Free-TV/IPTV',
    description: 'Browse country-by-country free TV playlists directly from the repository.',
    group: 'Movies & TV',
    formatLabel: 'Repo Picker',
    channelHint: 'Browse playlists',
    url: 'https://github.com/Free-TV/IPTV',
  },
  {
    id: 'iptv-org-docs',
    title: 'Documentaries',
    repoLabel: 'iptv-org/iptv',
    description: 'Public documentary, science, nature, and educational streams.',
    group: 'Movies & TV',
    formatLabel: 'HLS',
    channelHint: '230+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/documentary.m3u',
  },
  {
    id: 'iptv-org-sports',
    title: 'Sports Live',
    repoLabel: 'iptv-org/iptv',
    description: 'Free public sports networks, highlights, and live event channels.',
    group: 'Sports & News',
    formatLabel: 'HLS',
    channelHint: '530+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/sports.m3u',
  },
  {
    id: 'iptv-org-news',
    title: 'World News Live',
    repoLabel: 'iptv-org/iptv',
    description: '24/7 global and regional news broadcasts from public broadcasters.',
    group: 'Sports & News',
    formatLabel: 'HLS',
    channelHint: '1,000+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/news.m3u',
  },
  {
    id: 'iptv-org-music',
    title: 'Music TV',
    repoLabel: 'iptv-org/iptv',
    description: 'Continuous music video, concert, and radio TV streams.',
    group: 'Music & Kids',
    formatLabel: 'HLS',
    channelHint: '770+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/music.m3u',
  },
  {
    id: 'iptv-org-animation',
    title: 'Animation & Kids',
    repoLabel: 'iptv-org/iptv',
    description: 'Publicly available animation, cartoon, and family-friendly channels.',
    group: 'Music & Kids',
    formatLabel: 'HLS',
    channelHint: '180+ channels',
    url: 'https://iptv-org.github.io/iptv/categories/animation.m3u',
  },
];

export const STREAMING_REPO_GROUPS: Array<'All' | StreamingRepoGroup> = [
  'All',
  'Tamil & India',
  'Movies & TV',
  'Sports & News',
  'Music & Kids',
];
