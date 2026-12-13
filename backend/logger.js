import pino from "pino";

export function createLogger(level = "info") {
  return pino({
    level,
    base: undefined,
    timestamp: pino.stdTimeFunctions.isoTime,
    // Defence in depth: nothing secret should ever reach a log call, but redact anyway.
    redact: { paths: ["*.password", "*.token", "*.authorization", "*.cookie", "req.headers"], censor: "[redacted]" }
  });
}
