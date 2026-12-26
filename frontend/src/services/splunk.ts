/** Lien vers Splunk Web, où l'analyste se connecte avec son propre compte. */
export function searchLink(splunkWeb: string, spl: string, period = "30d"): string {
  const query = new URLSearchParams({
    q: spl.startsWith("|") || spl.startsWith("`") ? spl : `search ${spl}`,
    earliest: `-${period}`,
    latest: "now",
  });
  return `${splunkWeb}/app/mcp_sentinel/search?${query}`;
}

export function dashboardLink(splunkWeb: string, dashboard: string): string {
  return `${splunkWeb}/app/mcp_sentinel/${dashboard}`;
}
