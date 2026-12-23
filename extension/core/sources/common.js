// Helpers shared by adapters: watermark cursors and feed-retention gap checks.

// The cursor watermark is the newest publication/update date seen. Ingest
// commits it only after the records are durably stored.
export function nextWatermark(prev, dates) {
  const all = [prev?.watermark, ...dates].filter(Boolean).sort();
  return { watermark: all.at(-1) ?? null };
}

// A gap exists when the oldest item still available is newer than the point
// we need to resume from: items between were lost to feed retention.
export function retentionGap(allDates, since) {
  const sorted = allDates.filter(Boolean).sort();
  return Boolean(since && sorted.length && sorted[0] > since && sorted.length >= 10);
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
