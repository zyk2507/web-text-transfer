"use client";

import { useEffect, useRef, useState } from "react";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sm2 } from "sm-crypto-v2";

const MAX_BYTES = 1_048_576;
const MAX_LINES = 5000;

type ServerMessage = {
  type: string;
  text?: string;
  message?: string;
  ms?: number;
  count?: number;
  mode?: string;
  server_pub?: string;
  server_kem?: string;
  iv?: string;
  data?: string;
};

function byteLength(text: string) {
  return new TextEncoder().encode(text).length;
}

function countLines(text: string) {
  if (text === "") {
    return 0;
  }
  return text.split("\n").length;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const MAX_PARALLEL_CONNECTIONS = 5;

const encryptionOptions = [
  { value: "x25519", label: "X25519 (recommended)" },
  { value: "x25519mlkem768", label: "X25519 + ML-KEM-768 (hybrid)" },
  { value: "mlkem768", label: "ML-KEM-768 (post-quantum)" },
  { value: "sm2", label: "SM2" },
  { value: "none", label: "None" }
] as const;

function getEncryptionLabel(value: string) {
  return encryptionOptions.find((option) => option.value === value)?.label ?? value;
}

type ConnectionContext = {
  encryptionMode: string;
  cryptoKey: CryptoKey | null;
  cryptoReady: boolean;
};

function toArrayBuffer(bytes: Uint8Array) {
  const buffer = new ArrayBuffer(bytes.length);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function toBase64(bytes: Uint8Array) {
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary);
}

function fromBase64(value: string) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string) {
  const normalized = hex.length % 2 === 0 ? hex : `0${hex}`;
  const result = new Uint8Array(normalized.length / 2);
  for (let i = 0; i < result.length; i += 1) {
    result[i] = parseInt(normalized.slice(i * 2, i * 2 + 2), 16);
  }
  return result;
}

async function sha256(data: Uint8Array) {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

async function deriveAesKey(secret: Uint8Array, baseSalt: Uint8Array, password: string) {
  let salt = baseSalt;
  if (password) {
    const passwordBytes = textEncoder.encode(password);
    const combined = new Uint8Array(passwordBytes.length + baseSalt.length);
    combined.set(passwordBytes);
    combined.set(baseSalt, passwordBytes.length);
    salt = await sha256(combined);
  }

  const keyMaterial = await crypto.subtle.importKey("raw", toArrayBuffer(secret), "HKDF", false, [
    "deriveKey"
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(textEncoder.encode("web-text-transfer"))
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptEnvelope(key: CryptoKey, payload: unknown) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
  );
  return {
    type: "enc",
    iv: toBase64(iv),
    data: toBase64(ciphertext)
  };
}

async function decryptEnvelope(key: CryptoKey, msg: ServerMessage) {
  if (!msg.iv || !msg.data) {
    throw new Error("Missing encrypted payload");
  }
  const iv = fromBase64(msg.iv);
  const data = fromBase64(msg.data);
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data)
  );
  return JSON.parse(textDecoder.decode(plaintext)) as ServerMessage;
}

function buildWsUrl(
  base: string,
  channelId: string,
  encryption: string,
  clientId: string,
  password?: string
) {
  let normalized = base.trim();
  if (!normalized) {
    return null;
  }

  if (!/^https?:\/\//i.test(normalized) && !/^wss?:\/\//i.test(normalized)) {
    normalized = `http://${normalized}`;
  }

  let url: URL;
  try {
    url = new URL(normalized);
  } catch {
    return null;
  }

  if (url.protocol === "http:") {
    url.protocol = "ws:";
  } else if (url.protocol === "https:") {
    url.protocol = "wss:";
  } else if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    return null;
  }

  url.pathname = "/ws";
  url.searchParams.set("channel", channelId);
  if (clientId) {
    url.searchParams.set("client", clientId);
  }
  if (encryption) {
    url.searchParams.set("enc", encryption);
  }
  if (password) {
    url.searchParams.set("password", password);
  }
  return url.toString();
}

function validateLocal(text: string) {
  if (byteLength(text) > MAX_BYTES) {
    return "Text exceeds 1MB limit";
  }
  if (countLines(text) > MAX_LINES) {
    return "Text exceeds 5000 line limit";
  }
  return "";
}

export default function Home() {
  const [serverUrl, setServerUrl] = useState("http://localhost:8080");
  const [channelId, setChannelId] = useState("1");
  const [channelPassword, setChannelPassword] = useState("");
  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("Not connected");
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [signalStrength, setSignalStrength] = useState(0);
  const [peerCount, setPeerCount] = useState<number | null>(null);
  const [encryptionMode, setEncryptionMode] = useState("none");
  const [cryptoReady, setCryptoReady] = useState(false);
  const [showExitConfirm, setShowExitConfirm] = useState(false);
  const [encryptionChoice, setEncryptionChoice] = useState("x25519");
  const [showEncryptionMenu, setShowEncryptionMenu] = useState(false);
  const [hasSession, setHasSession] = useState(false);
  const [copied, setCopied] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  const encryptionMenuRef = useRef<HTMLDivElement | null>(null);
  const lastLatencyAtRef = useRef<number>(0);
  const desiredConnectionRef = useRef(false);
  const wsUrlRef = useRef<string | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reconnectAttemptRef = useRef(0);
  const cryptoKeyRef = useRef<CryptoKey | null>(null);
  const passwordRef = useRef("");
  const clientIdRef = useRef("");
  const pendingSocketsRef = useRef<Map<WebSocket, ConnectionContext>>(new Map());
  const composingRef = useRef(false);
  const skipNextChangeRef = useRef(false);
  const pendingRemoteTextRef = useRef<string | null>(null);

  useEffect(() => {
    if (typeof window !== "undefined") {
      clientIdRef.current = getClientId();
      const saved = loadSavedConnection();
      if (saved) {
        setServerUrl(saved.serverUrl);
        setChannelId(saved.channelId);
        setChannelPassword(saved.password);
        setEncryptionChoice(saved.encryption);
        passwordRef.current = saved.password;
        const wsUrl = buildWsUrl(
          saved.serverUrl,
          saved.channelId,
          saved.encryption,
          clientIdRef.current,
          saved.password
        );
        if (wsUrl) {
          desiredConnectionRef.current = true;
          wsUrlRef.current = wsUrl;
          setHasSession(true);
          reconnectAttemptRef.current = 0;
          startConnection(wsUrl, MAX_PARALLEL_CONNECTIONS);
        }
      } else if (process.env.NODE_ENV === "production") {
        setServerUrl(window.location.origin);
      }
    }
    return () => {
      desiredConnectionRef.current = false;
      if (reconnectTimerRef.current) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
      wsRef.current?.close();
    };
  }, []);

  useEffect(() => {
    const handleOnline = () => {
      if (desiredConnectionRef.current && !connected) {
        reconnectAttemptRef.current = 0;
        scheduleReconnect(0);
      }
    };
    const handleOffline = () => {
      if (desiredConnectionRef.current) {
        setStatus("Offline");
      }
    };

    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, [connected]);

  useEffect(() => {
    const handlePointerDown = (event: MouseEvent) => {
      if (!showEncryptionMenu) {
        return;
      }
      const target = event.target as Node | null;
      if (encryptionMenuRef.current && target && !encryptionMenuRef.current.contains(target)) {
        setShowEncryptionMenu(false);
      }
    };
    window.addEventListener("pointerdown", handlePointerDown);
    return () => {
      window.removeEventListener("pointerdown", handlePointerDown);
    };
  }, [showEncryptionMenu]);

  useEffect(() => {
    if (!connected) {
      setLatencyMs(null);
      setSignalStrength(0);
      setPeerCount(null);
      lastLatencyAtRef.current = 0;
      return;
    }

    const staleInterval = setInterval(() => {
      if (lastLatencyAtRef.current === 0) {
        return;
      }
      if (Date.now() - lastLatencyAtRef.current > 15000) {
        setLatencyMs(null);
        setSignalStrength(0);
      }
    }, 1000);

    return () => {
      clearInterval(staleInterval);
    };
  }, [connected]);

  const updateSignal = (rtt: number | null) => {
    if (rtt === null) {
      setSignalStrength(1);
      return;
    }
    if (rtt <= 100) {
      setSignalStrength(4);
    } else if (rtt <= 250) {
      setSignalStrength(3);
    } else if (rtt <= 500) {
      setSignalStrength(2);
    } else if (rtt <= 1000) {
      setSignalStrength(1);
    } else {
      setSignalStrength(0);
    }
  };

  const handleAppMessage = (msg: ServerMessage) => {
    if (msg.type === "state") {
      if (composingRef.current) {
        pendingRemoteTextRef.current = msg.text ?? "";
        return;
      }
      setText(msg.text ?? "");
      return;
    }
    if (msg.type === "error") {
      const message = msg.message ?? "Unknown error";
      setError(message);
      if (message.toLowerCase().includes("password")) {
        desiredConnectionRef.current = false;
        clearReconnect();
        setHasSession(false);
        clearSavedConnection();
      }
      return;
    }
    if (msg.type === "latency") {
      const now = Date.now();
      const rtt = Math.max(0, msg.ms ?? 0);
      lastLatencyAtRef.current = now;
      setLatencyMs(rtt);
      updateSignal(rtt);
      return;
    }
    if (msg.type === "count") {
      setPeerCount(msg.count ?? 0);
    }
  };

  const handleHello = async (msg: ServerMessage, ws: WebSocket, ctx: ConnectionContext) => {
    if (!msg.mode) {
      setError("Missing encryption mode");
      return;
    }
    ctx.encryptionMode = msg.mode;
    ctx.cryptoReady = false;
    ctx.cryptoKey = null;
    if (wsRef.current === ws || !wsRef.current) {
      setEncryptionMode(msg.mode);
      setCryptoReady(false);
      cryptoKeyRef.current = null;
      setStatus("Establishing secure channel...");
    }

    const baseSalt = crypto.getRandomValues(new Uint8Array(16));
    const password = passwordRef.current;

    if (msg.mode === "x25519") {
      if (!msg.server_pub) {
        setError("Missing server public key");
        return;
      }
      const serverPub = fromBase64(msg.server_pub);
      const priv = x25519.utils.randomSecretKey();
      const pub = x25519.getPublicKey(priv);
      const shared = x25519.getSharedSecret(priv, serverPub);
      const key = await deriveAesKey(shared, baseSalt, password);
      ctx.cryptoKey = key;
      if (wsRef.current === ws || !wsRef.current) {
        cryptoKeyRef.current = key;
      }
      ws.send(
        JSON.stringify({
          type: "key",
          client_pub: toBase64(pub),
          salt: toBase64(baseSalt)
        })
      );
      return;
    }

    if (msg.mode === "x25519mlkem768") {
      if (!msg.server_pub || !msg.server_kem) {
        setError("Missing server key material");
        return;
      }
      const serverPub = fromBase64(msg.server_pub);
      const serverKem = fromBase64(msg.server_kem);
      const priv = x25519.utils.randomSecretKey();
      const pub = x25519.getPublicKey(priv);
      const sharedX = x25519.getSharedSecret(priv, serverPub);
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(serverKem);
      const combined = new Uint8Array(sharedX.length + sharedSecret.length);
      combined.set(sharedX);
      combined.set(sharedSecret, sharedX.length);
      const key = await deriveAesKey(combined, baseSalt, password);
      ctx.cryptoKey = key;
      if (wsRef.current === ws || !wsRef.current) {
        cryptoKeyRef.current = key;
      }
      ws.send(
        JSON.stringify({
          type: "key",
          client_pub: toBase64(pub),
          kem_ct: toBase64(cipherText),
          salt: toBase64(baseSalt)
        })
      );
      return;
    }

    if (msg.mode === "sm2") {
      if (!msg.server_pub) {
        setError("Missing server public key");
        return;
      }
      const symKey = crypto.getRandomValues(new Uint8Array(32));
      const key = await deriveAesKey(symKey, baseSalt, password);
      ctx.cryptoKey = key;
      if (wsRef.current === ws || !wsRef.current) {
        cryptoKeyRef.current = key;
      }
      const symKeyHex = bytesToHex(symKey);
      let encryptedKeyHex = sm2.doEncrypt(symKeyHex, msg.server_pub, 1);
      if (!encryptedKeyHex.startsWith("04")) {
        encryptedKeyHex = `04${encryptedKeyHex}`;
      }
      ws.send(
        JSON.stringify({
          type: "key",
          encrypted_key: encryptedKeyHex,
          salt: toBase64(baseSalt)
        })
      );
      return;
    }

    if (msg.mode === "mlkem768") {
      if (!msg.server_kem) {
        setError("Missing server KEM key");
        return;
      }
      const serverKem = fromBase64(msg.server_kem);
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(serverKem);
      const key = await deriveAesKey(sharedSecret, baseSalt, password);
      ctx.cryptoKey = key;
      if (wsRef.current === ws || !wsRef.current) {
        cryptoKeyRef.current = key;
      }
      ws.send(
        JSON.stringify({
          type: "key",
          kem_ct: toBase64(cipherText),
          salt: toBase64(baseSalt)
        })
      );
      return;
    }

    if (msg.mode === "none") {
      ctx.cryptoReady = true;
      if (wsRef.current === ws || !wsRef.current) {
        setCryptoReady(true);
      }
      setStatus("Connected");
    } else {
      setError(`Unsupported encryption mode ${msg.mode}`);
    }
  };

  const clearReconnect = () => {
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

  const closePendingSockets = (keep?: WebSocket) => {
    pendingSocketsRef.current.forEach((_, socket) => {
      if (socket !== keep) {
        socket.close();
      }
    });
    if (keep) {
      pendingSocketsRef.current.delete(keep);
    } else {
      pendingSocketsRef.current.clear();
    }
  };

  const promoteConnection = (ws: WebSocket, ctx: ConnectionContext) => {
    if (wsRef.current === ws) {
      return;
    }
    closePendingSockets(ws);
    if (wsRef.current && wsRef.current !== ws) {
      wsRef.current.close();
    }
    wsRef.current = ws;
    cryptoKeyRef.current = ctx.cryptoKey;
    setEncryptionMode(ctx.encryptionMode);
    setCryptoReady(ctx.cryptoReady || ctx.encryptionMode === "none");
    setConnected(true);
    setConnecting(false);
    reconnectAttemptRef.current = 0;
    setStatus("Connected");
  };

  const handlePendingFailure = (ws: WebSocket) => {
    pendingSocketsRef.current.delete(ws);
    if (pendingSocketsRef.current.size === 0 && !wsRef.current && desiredConnectionRef.current) {
      setConnecting(false);
      setStatus("Reconnect failed");
      desiredConnectionRef.current = false;
    }
  };

  const openSocket = (wsUrl: string, selectedMode: string) => {
    const ws = new WebSocket(wsUrl);
    const ctx: ConnectionContext = {
      encryptionMode: selectedMode === "none" ? "none" : selectedMode,
      cryptoKey: null,
      cryptoReady: selectedMode === "none"
    };
    pendingSocketsRef.current.set(ws, ctx);

    ws.onopen = () => {
      if (selectedMode === "none") {
        if (!wsRef.current) {
          promoteConnection(ws, ctx);
        } else {
          ws.close();
        }
      }
    };

    ws.onmessage = (event) => {
      void (async () => {
        try {
          const msg = JSON.parse(event.data) as ServerMessage;
          if (msg.type === "hello") {
            if (wsRef.current && wsRef.current !== ws) {
              ws.close();
              return;
            }
            await handleHello(msg, ws, ctx);
            return;
          }
          if (msg.type === "ready") {
            ctx.cryptoReady = true;
            if (!wsRef.current) {
              promoteConnection(ws, ctx);
            } else if (wsRef.current !== ws) {
              ws.close();
            } else {
              setCryptoReady(true);
              setStatus("Connected");
            }
            return;
          }
          if (msg.type === "enc") {
            if (wsRef.current !== ws) {
              return;
            }
            if (!cryptoKeyRef.current) {
              setError("Missing decryption key");
              return;
            }
            const inner = await decryptEnvelope(cryptoKeyRef.current, msg);
            handleAppMessage(inner);
            return;
          }
          if (wsRef.current !== ws) {
            return;
          }
          handleAppMessage(msg);
        } catch {
          setError("Received invalid server message");
        }
      })();
    };

    ws.onerror = () => {
      if (wsRef.current === ws) {
        setError("Connection error");
      }
    };

    ws.onclose = () => {
      if (wsRef.current === ws) {
        setConnected(false);
        setConnecting(false);
        setStatus("Disconnected");
        setLatencyMs(null);
        setSignalStrength(0);
        setPeerCount(null);
        if (!desiredConnectionRef.current) {
          setEncryptionMode("none");
          setCryptoReady(false);
        }
        cryptoKeyRef.current = null;
        scheduleReconnect();
        return;
      }
      handlePendingFailure(ws);
    };
  };

  const startConnection = (wsUrl: string, parallel: number) => {
    clearReconnect();
    closePendingSockets();
    setConnecting(true);
    setStatus("Connecting...");
    const selectedMode = encryptionChoice === "none" ? "none" : encryptionChoice;
    const total = Math.max(1, parallel);
    for (let i = 0; i < total; i += 1) {
      openSocket(wsUrl, selectedMode);
    }
  };

  const scheduleReconnect = (delayMs?: number) => {
    if (!desiredConnectionRef.current || reconnectTimerRef.current || !wsUrlRef.current) {
      return;
    }
    const attempt = reconnectAttemptRef.current;
    const delay =
      typeof delayMs === "number"
        ? delayMs
        : Math.min(10000, 500 * Math.pow(2, attempt));
    setStatus(`Reconnecting in ${Math.ceil(delay / 1000)}s...`);
    reconnectTimerRef.current = setTimeout(() => {
      reconnectTimerRef.current = null;
      startConnection(wsUrlRef.current as string, MAX_PARALLEL_CONNECTIONS);
    }, delay);
    reconnectAttemptRef.current = Math.min(attempt + 1, 6);
  };

    const handleConnect = () => {
    setError("");

    const parsed = parseChannelInput(channelId, channelPassword);
    if ("error" in parsed) {
      setError(parsed.error);
      return;
    }
    if (parsed.channel.length > 8) {
      setError("Channel ID must be 8 characters or less");
      return;
    }

    passwordRef.current = parsed.password;

    const wsUrl = buildWsUrl(
      serverUrl,
      parsed.channel,
      encryptionChoice,
      clientIdRef.current,
      parsed.password
    );
    if (!wsUrl) {
      setError("Invalid URL");
      return;
    }

    saveConnection({
      serverUrl,
      channelId: parsed.channel,
      password: parsed.password,
      encryption: encryptionChoice
    });

    desiredConnectionRef.current = true;
    wsUrlRef.current = wsUrl;
    reconnectAttemptRef.current = 0;
    setHasSession(true);
    startConnection(wsUrl, 1);
  };

  const sendAppMessage = async (payload: ServerMessage) => {
    if (!wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) {
      return;
    }
    if (encryptionMode !== "none") {
      if (!cryptoReady || !cryptoKeyRef.current) {
        setError("Secure channel not ready yet");
        return;
      }
      const encrypted = await encryptEnvelope(cryptoKeyRef.current, payload);
      wsRef.current.send(JSON.stringify(encrypted));
      return;
    }
    wsRef.current.send(JSON.stringify(payload));
  };

  const sendText = async (nextText: string) => {
    const validationError = validateLocal(nextText);
    if (validationError) {
      setError(validationError);
      return;
    }

    setError("");
    setText(nextText);

    await sendAppMessage({ type: "text", text: nextText });
  };

  const handleTextChange = (event: React.ChangeEvent<HTMLTextAreaElement>) => {
    const value = event.target.value;
    setText(value);
    if (skipNextChangeRef.current) {
      skipNextChangeRef.current = false;
      return;
    }
    if (composingRef.current) {
      return;
    }
    void sendText(value);
  };

  const handleCompositionStart = () => {
    composingRef.current = true;
    pendingRemoteTextRef.current = null;
  };

  const handleCompositionEnd = (event: React.CompositionEvent<HTMLTextAreaElement>) => {
    composingRef.current = false;
    const value = event.currentTarget.value;
    skipNextChangeRef.current = true;
    setText(value);
    void sendText(value);
    pendingRemoteTextRef.current = null;
  };

  const handleClear = async () => {
    await sendAppMessage({ type: "clear" });
  };

  const handleReconnect = () => {
    setError("");
    if (!wsUrlRef.current) {
      setError("No connection info to reconnect");
      return;
    }
    desiredConnectionRef.current = false;
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    desiredConnectionRef.current = true;
    reconnectAttemptRef.current = 0;
    startConnection(wsUrlRef.current, MAX_PARALLEL_CONNECTIONS);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Failed to copy text");
    }
  };

  const handleExit = async () => {
    setShowExitConfirm(false);
    setError("");
    desiredConnectionRef.current = false;
    clearReconnect();
    closePendingSockets();
    clearSavedConnection();
    if (encryptionMode === "none" || cryptoReady) {
      await sendAppMessage({ type: "exit" });
    }
    wsRef.current?.close();
    setConnected(false);
    setHasSession(false);
    setStatus("Disconnected");
  };

  const canEdit = connected && (encryptionMode === "none" || cryptoReady);
  const isConnecting = connecting || (hasSession && desiredConnectionRef.current && !connected);
  const statusDotClass = connected
    ? "bg-emerald-500"
    : isConnecting
    ? "bg-amber-400"
    : "bg-rose-500";

  return (
    <main className="mx-auto max-w-4xl px-5 py-10">
      <div className="rounded-2xl bg-white p-6 shadow-xl shadow-slate-200/60">
        <h1 className="text-2xl font-semibold text-slate-900">Web Text Transfer</h1>
        <p className="mt-2 text-slate-600">
          Share a large text box instantly with anyone on the same channel.
        </p>

        {!hasSession && (
          <>
            <label className="mt-6 block text-sm font-semibold text-slate-700" htmlFor="url">
              Server URL
            </label>
            <input
              id="url"
              value={serverUrl}
              onChange={(event) => setServerUrl(event.target.value)}
              placeholder="http://localhost:8080"
              className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-200"
            />

            <label className="mt-6 block text-sm font-semibold text-slate-700" htmlFor="channel">
              Channel ID
            </label>
            <input
              id="channel"
              type="text"
              value={channelId}
              onChange={(event) => setChannelId(event.target.value)}
              placeholder="room1"
              className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-200"
            />
            <p className="mt-2 text-xs text-slate-500">
              Optional: add a password below, or use the format{" "}
              <span className="font-semibold">channel:password</span>.
            </p>

            <label className="mt-4 block text-sm font-semibold text-slate-700" htmlFor="password">
              Password (optional)
            </label>
            <input
              id="password"
              type="password"
              value={channelPassword}
              onChange={(event) => setChannelPassword(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  handleConnect();
                }
              }}
              placeholder="secret"
              className="mt-2 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-200"
            />

            <label className="mt-4 block text-sm font-semibold text-slate-700" htmlFor="encryption">
              Encryption
            </label>
            <div ref={encryptionMenuRef} className="relative mt-2">
              <button
                id="encryption"
                type="button"
                aria-haspopup="listbox"
                aria-expanded={showEncryptionMenu}
                onClick={() => setShowEncryptionMenu((prev) => !prev)}
                className="flex w-full items-center justify-between rounded-lg border border-slate-300 bg-white px-3 py-2 text-left text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-200"
              >
                <span className="text-slate-700">{getEncryptionLabel(encryptionChoice)}</span>
                <svg
                  viewBox="0 0 20 20"
                  fill="currentColor"
                  className="h-4 w-4 text-slate-400"
                  aria-hidden="true"
                >
                  <path
                    fillRule="evenodd"
                    d="M5.23 7.21a.75.75 0 0 1 1.06.02L10 11.06l3.71-3.83a.75.75 0 1 1 1.08 1.04l-4.25 4.39a.75.75 0 0 1-1.08 0L5.21 8.27a.75.75 0 0 1 .02-1.06Z"
                    clipRule="evenodd"
                  />
                </svg>
              </button>
              {showEncryptionMenu && (
                <div
                  role="listbox"
                  className="absolute z-10 mt-2 w-full rounded-lg border border-slate-200 bg-white py-1 text-sm shadow-lg"
                >
                  {encryptionOptions.map((option) => (
                    <button
                      key={option.value}
                      type="button"
                      role="option"
                      aria-selected={encryptionChoice === option.value}
                      onClick={() => {
                        setEncryptionChoice(option.value);
                        setShowEncryptionMenu(false);
                      }}
                      className={`flex w-full items-center justify-between px-3 py-2 text-left transition ${
                        encryptionChoice === option.value
                          ? "bg-blue-50 text-blue-700"
                          : "text-slate-700 hover:bg-slate-100"
                      }`}
                    >
                      <span>{option.label}</span>
                      {encryptionChoice === option.value && (
                        <span className="text-xs font-semibold text-blue-600">Selected</span>
                      )}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <button
              onClick={handleConnect}
              disabled={connecting}
              className="mt-6 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {connecting ? "Connecting..." : "Connect"}
            </button>
          </>
        )}

        {hasSession && (
          <>
            <div className="mt-2 flex items-center gap-2 text-sm text-slate-500">
              <span className={`h-2.5 w-2.5 rounded-full ${statusDotClass}`} />
              <span>{status}</span>
              {encryptionMode !== "none" && (
                <>
                  {" "}
                  ·{" "}
                  {cryptoReady
                    ? `Encrypted (${encryptionMode.toUpperCase()})`
                    : "Securing channel..."}
                </>
              )}
            </div>
            <div className="mt-4 flex flex-wrap gap-5 text-sm text-slate-700">
              <div>
                <span className="font-semibold">Latency:</span>{" "}
                {latencyMs === null ? "--" : `${latencyMs.toFixed(0)} ms`}
              </div>
              <div>
                <span className="font-semibold">People:</span>{" "}
                {peerCount === null ? "--" : peerCount}
              </div>
              <div className="flex items-center gap-2">
                <span className="font-semibold">Signal:</span>
                <span className="flex items-end gap-1">
                  {[1, 2, 3, 4].map((level) => (
                    <span
                      key={level}
                      className={`inline-block w-1.5 rounded-sm ${
                        level === 1
                          ? "h-2.5"
                          : level === 2
                          ? "h-3.5"
                          : level === 3
                          ? "h-4.5"
                          : "h-5.5"
                      } ${signalStrength >= level ? "bg-emerald-500" : "bg-slate-200"}`}
                    />
                  ))}
                </span>
                <span className="text-slate-500">
                  {signalStrength >= 4
                    ? "Excellent"
                    : signalStrength === 3
                    ? "Good"
                    : signalStrength === 2
                    ? "Fair"
                    : signalStrength === 1
                    ? "Poor"
                    : "Offline"}
                </span>
              </div>
            </div>
            <textarea
              value={text}
              onChange={handleTextChange}
              onCompositionStart={handleCompositionStart}
              onCompositionEnd={handleCompositionEnd}
              placeholder="Start typing..."
              disabled={!canEdit}
              className="mt-4 min-h-[420px] w-full resize-y rounded-xl border border-slate-300 bg-white px-3 py-3 font-mono text-sm focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-200"
            />
            <div className="mt-3 flex flex-wrap gap-3">
              <button
                className="rounded-lg bg-rose-500 px-4 py-2 text-sm font-medium text-white transition hover:bg-rose-600 disabled:cursor-not-allowed disabled:opacity-60"
                disabled={!canEdit}
                onClick={() => void handleClear()}
              >
                Clear Text
              </button>
              <button
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
                onClick={handleReconnect}
              >
                Reconnect
              </button>
              <button
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
                onClick={() => void handleCopy()}
                disabled={!text}
              >
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
            <div className="mt-3">
              <button
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50"
                onClick={() => setShowExitConfirm(true)}
              >
                Exit
              </button>
            </div>
            <div className="mt-2 text-sm text-slate-500">
              {byteLength(text).toLocaleString()} bytes · {countLines(text)} lines
            </div>
          </>
        )}

        {!hasSession && (
          <div className="mt-2 flex items-center gap-2 text-sm text-slate-500">
            <span className={`h-2.5 w-2.5 rounded-full ${statusDotClass}`} />
            <span>{status}</span>
          </div>
        )}
        {error && <div className="mt-3 font-semibold text-rose-600">{error}</div>}
      </div>

      {showExitConfirm && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/30 px-4">
          <div className="w-full max-w-md rounded-2xl bg-white p-6 shadow-xl">
            <h2 className="text-lg font-semibold text-slate-900">Exit channel?</h2>
            <p className="mt-2 text-sm text-slate-600">
              Leaving will disconnect you. If you are the last person in the channel, the
              channel data and password will be cleared immediately.
            </p>
            <div className="mt-5 flex justify-end gap-3">
              <button
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                onClick={() => setShowExitConfirm(false)}
              >
                Cancel
              </button>
              <button
                className="rounded-lg bg-rose-500 px-4 py-2 text-sm font-medium text-white hover:bg-rose-600"
                onClick={() => void handleExit()}
              >
                Exit
              </button>
            </div>
          </div>
        </div>
      )}
    </main>
  );
}
type ChannelParseResult =
  | { error: string }
  | {
      channel: string;
      password: string;
    };

function parseChannelInput(value: string, passwordValue: string): ChannelParseResult {
  const raw = value.trim();
  if (!raw) {
    return { error: "Channel ID is required" };
  }
  const colonIndex = raw.indexOf(":");
  const inlinePassword = colonIndex === -1 ? "" : raw.slice(colonIndex + 1);
  const channel = colonIndex === -1 ? raw : raw.slice(0, colonIndex).trim();
  const trimmedPassword = passwordValue.trim();
  if (!channel) {
    return { error: "Channel ID is required" };
  }
  if (inlinePassword && trimmedPassword) {
    return { error: "Enter the password either in the password field or after ':'" };
  }
  if (colonIndex !== -1 && !inlinePassword) {
    return { error: "Password is required for protected channels" };
  }
  return { channel, password: trimmedPassword || inlinePassword };
}

type SavedConnection = {
  serverUrl: string;
  channelId: string;
  password: string;
  encryption: string;
};

const CLIENT_ID_KEY = "wtt:clientId";

function getClientId() {
  try {
    const existing = localStorage.getItem(CLIENT_ID_KEY);
    if (existing) {
      return existing;
    }
    let id = "";
    const cryptoObj =
      typeof globalThis !== "undefined" &&
      "crypto" in globalThis &&
      globalThis.crypto
        ? (globalThis.crypto as Crypto)
        : undefined;
    if (cryptoObj) {
      if (typeof cryptoObj.randomUUID === "function") {
        id = cryptoObj.randomUUID();
      } else if (typeof cryptoObj.getRandomValues === "function") {
        const bytes = new Uint8Array(16);
        cryptoObj.getRandomValues(bytes);
        id = Array.from(bytes)
          .map((byte) => byte.toString(16).padStart(2, "0"))
          .join("");
      }
    }
    if (!id) {
      id = `${Date.now()}${Math.random().toString(16).slice(2)}`;
    }
    localStorage.setItem(CLIENT_ID_KEY, id);
    return id;
  } catch {
    return "";
  }
}

function saveConnection(value: SavedConnection) {
  try {
    localStorage.setItem("wtt:lastConnection", JSON.stringify(value));
  } catch {
    // ignore storage errors
  }
}

function loadSavedConnection(): SavedConnection | null {
  try {
    const raw = localStorage.getItem("wtt:lastConnection");
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as SavedConnection;
    if (!parsed.serverUrl || !parsed.channelId) {
      return null;
    }
    if (parsed.channelId.length > 8) {
      return null;
    }
    const enc = parsed.encryption || "x25519";
    if (!["x25519", "x25519mlkem768", "mlkem768", "sm2", "none"].includes(enc)) {
      return null;
    }
    return { ...parsed, encryption: enc };
  } catch {
    return null;
  }
}

function clearSavedConnection() {
  try {
    localStorage.removeItem("wtt:lastConnection");
  } catch {
    // ignore storage errors
  }
}
