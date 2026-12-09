/** Use the fallback for empty or invalid input while preserving a valid zero. */
export function numberOr(value: string, fallback: number): number {
  if (!value.trim()) return fallback;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}
