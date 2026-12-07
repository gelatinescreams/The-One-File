export const runtimeStats = { loopLagMs: 0, loopLagMaxMs: 0, httpRequests: 0, stateMessages: 0, stateLastMs: 0, stateMaxMs: 0 };

const LAG_STEP_MS = 500;
const LAG_WINDOW = 120;
const lagWindow: number[] = [];
let lagTimer: ReturnType<typeof setInterval> | null = null;

export function startLoopLagMonitor(): void {
  if (lagTimer) return;
  let expected = performance.now() + LAG_STEP_MS;
  lagTimer = setInterval(() => {
    const now = performance.now();
    const lag = Math.max(0, now - expected);
    expected = now + LAG_STEP_MS;
    runtimeStats.loopLagMs = lag;
    lagWindow.push(lag);
    if (lagWindow.length > LAG_WINDOW) lagWindow.shift();
    let max = 0;
    for (const v of lagWindow) if (v > max) max = v;
    runtimeStats.loopLagMaxMs = max;
  }, LAG_STEP_MS);
  (lagTimer as any).unref?.();
}

export function stopLoopLagMonitor(): void {
  if (lagTimer) { clearInterval(lagTimer); lagTimer = null; }
}

export function noteHttpRequest(): void {
  runtimeStats.httpRequests++;
}

export function noteStateMessage(ms: number): void {
  runtimeStats.stateMessages++;
  runtimeStats.stateLastMs = ms;
  if (ms > runtimeStats.stateMaxMs) runtimeStats.stateMaxMs = ms;
}
