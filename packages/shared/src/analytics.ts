/** Shared pure time-series & latency analytics calculation (zero node:* imports). */

export interface AnalyticsLogInput {
  at: number;
  path: string;
  status: number;
  ms: number;
  upBytes: number;
  downBytes: number;
  routeId: string;
}

export interface AnalyticsRouteInput {
  id: string;
  usernameLower: string;
  slot: number;
  slug?: string | null;
  stats?: { requestsCount: number; errorCount: number; upBytes: number; downBytes: number };
}

export interface AnalyticsResult {
  summary: {
    totalRequests: number;
    totalErrors: number;
    totalUpBytes: number;
    totalDownBytes: number;
  };
  statusClasses: { "2xx": number; "3xx": number; "4xx": number; "5xx": number };
  latency: { p50: number; p95: number; avg: number; count: number };
  hourlyBuckets: Array<{ hour: string; requests: number; errors: number; bytes: number; avgMs: number }>;
  topPaths: Array<{ path: string; count: number; errors: number; avgMs: number }>;
  routes: Array<{
    routeId: string;
    path: string;
    requestsCount: number;
    errorCount: number;
    upBytes: number;
    downBytes: number;
    totalBytes: number;
  }>;
}

export function computeAnalytics(
  logs: AnalyticsLogInput[],
  routes: AnalyticsRouteInput[],
  now = Date.now(),
): AnalyticsResult {
  const statusClasses = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  const latencies: number[] = [];
  let latSum = 0;

  const hourStart = Math.floor(now / 3600_000) * 3600_000 - 23 * 3600_000;
  const buckets = Array.from({ length: 24 }, (_, i) => ({
    ts: hourStart + i * 3600_000,
    hour: new Date(hourStart + i * 3600_000).toISOString().slice(0, 13) + ":00Z",
    requests: 0,
    errors: 0,
    bytes: 0,
    msSum: 0,
  }));

  const pathAgg = new Map<string, { count: number; errors: number; msSum: number }>();

  for (const l of logs) {
    if (l.status >= 200 && l.status < 300) statusClasses["2xx"]++;
    else if (l.status >= 300 && l.status < 400) statusClasses["3xx"]++;
    else if (l.status >= 400 && l.status < 500) statusClasses["4xx"]++;
    else if (l.status >= 500) statusClasses["5xx"]++;

    const ms = Math.max(0, Number(l.ms) || 0);
    latencies.push(ms);
    latSum += ms;

    const bIdx = Math.floor((l.at - hourStart) / 3600_000);
    if (bIdx >= 0 && bIdx < 24) {
      const b = buckets[bIdx];
      b.requests += 1;
      if (l.status >= 500) b.errors += 1;
      b.bytes += (l.upBytes || 0) + (l.downBytes || 0);
      b.msSum += ms;
    }

    const pKey = (l.path || "/").split("?")[0] || "/";
    const pa = pathAgg.get(pKey) ?? { count: 0, errors: 0, msSum: 0 };
    pa.count += 1;
    if (l.status >= 500) pa.errors += 1;
    pa.msSum += ms;
    pathAgg.set(pKey, pa);
  }

  latencies.sort((a, b) => a - b);
  const n = latencies.length;
  const p50 = n === 0 ? 0 : latencies[Math.floor(0.5 * (n - 1))];
  const p95 = n === 0 ? 0 : latencies[Math.min(n - 1, Math.floor(0.95 * (n - 1)))];
  const avg = n === 0 ? 0 : Math.round(latSum / n);

  const routeViews = routes.map((r) => {
    const st = r.stats ?? { requestsCount: 0, errorCount: 0, upBytes: 0, downBytes: 0 };
    const path = r.slot === 1 ? `/${r.usernameLower}` : `/${r.usernameLower}/${r.slot}`;
    return {
      routeId: r.id,
      path,
      requestsCount: st.requestsCount,
      errorCount: st.errorCount,
      upBytes: st.upBytes,
      downBytes: st.downBytes,
      totalBytes: st.upBytes + st.downBytes,
    };
  });

  let totalRequests = 0;
  let totalErrors = 0;
  let totalUpBytes = 0;
  let totalDownBytes = 0;
  for (const rv of routeViews) {
    totalRequests += rv.requestsCount;
    totalErrors += rv.errorCount;
    totalUpBytes += rv.upBytes;
    totalDownBytes += rv.downBytes;
  }
  if (totalRequests === 0 && logs.length > 0) {
    totalRequests = logs.length;
    totalErrors = statusClasses["5xx"];
    for (const l of logs) {
      totalUpBytes += l.upBytes || 0;
      totalDownBytes += l.downBytes || 0;
    }
  }

  const topPaths = [...pathAgg.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10)
    .map(([p, v]) => ({
      path: p,
      count: v.count,
      errors: v.errors,
      avgMs: v.count ? Math.round(v.msSum / v.count) : 0,
    }));

  return {
    summary: { totalRequests, totalErrors, totalUpBytes, totalDownBytes },
    statusClasses,
    latency: { p50, p95, avg, count: n },
    hourlyBuckets: buckets.map((b) => ({
      hour: b.hour,
      requests: b.requests,
      errors: b.errors,
      bytes: b.bytes,
      avgMs: b.requests ? Math.round(b.msSum / b.requests) : 0,
    })),
    topPaths,
    routes: routeViews.sort((a, b) => b.requestsCount - a.requestsCount),
  };
}
