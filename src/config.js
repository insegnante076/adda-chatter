const DAY_MS = 24 * 60 * 60 * 1000;

function positiveInteger(env, name) {
  const value = Number(env[name]);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`Invalid configuration: ${name} must be a positive integer`);
  }
  return value;
}

export function readConfig(env) {
  const roomTtlDays = positiveInteger(env, "ROOM_TTL_DAYS");
  const rateLimitWindowSeconds = positiveInteger(env, "RATE_LIMIT_WINDOW_SECONDS");
  if (roomTtlDays > Math.floor(Number.MAX_SAFE_INTEGER / DAY_MS)) {
    throw new Error("Invalid configuration: ROOM_TTL_DAYS is too large");
  }
  if (rateLimitWindowSeconds > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) {
    throw new Error("Invalid configuration: RATE_LIMIT_WINDOW_SECONDS is too large");
  }

  return {
    maxHistoryMessages: positiveInteger(env, "MAX_HISTORY_MESSAGES"),
    roomTtlDays,
    roomTtlMs: roomTtlDays * DAY_MS,
    maxMessageChars: positiveInteger(env, "MAX_MESSAGE_CHARS"),
    maxEncryptedMessageChars: positiveInteger(env, "MAX_ENCRYPTED_MESSAGE_CHARS"),
    maxMetadataChars: positiveInteger(env, "MAX_METADATA_CHARS"),
    maxPeersPerRoom: positiveInteger(env, "MAX_PEERS_PER_ROOM"),
    rateLimitWindowMs: rateLimitWindowSeconds * 1000,
    rateLimitMessages: positiveInteger(env, "RATE_LIMIT_MESSAGES"),
  };
}
