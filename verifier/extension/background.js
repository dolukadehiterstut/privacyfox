"use strict";

/*
 * privacyFox verifier extension.
 *
 * This extension does exactly one thing: it asks a small set of public
 * "what is my IP" endpoints for the address that the browser is currently
 * using, and sends the answer to the native host.  It does not read tabs,
 * cookies, history or storage, and it does not set a proxy.  The VPN
 * extension under test is the only thing that decides where the request
 * goes.
 *
 * If the request fails, that is a valid and useful result: it means the
 * browser could not reach the endpoint through the tunnel, so the helper
 * keeps the session fail-closed.
 */

const HOST_NAME = "io.github.privacyfox.verifier";
const ENDPOINTS = [
  "https://api.ipify.org?format=text",
  "https://ifconfig.me/ip",
  "https://icanhazip.com/"
];
const RETRY_MS = 5000;

let port = null;
let inFlight = false;

function connect() {
  if (port) {
    return;
  }
  try {
    port = browser.runtime.connectNative(HOST_NAME);
  } catch (_error) {
    port = null;
    setTimeout(connect, RETRY_MS);
    return;
  }
  port.onMessage.addListener((message) => {
    if (message && message.type === "check") {
      void checkExit();
    }
  });
  port.onDisconnect.addListener(() => {
    port = null;
    setTimeout(connect, RETRY_MS);
  });
}

async function fetchAddress(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(url, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      redirect: "follow",
      signal: controller.signal,
      headers: { "Accept": "text/plain" }
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const text = (await response.text()).trim();
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) {
      throw new Error("response was not an IPv4 address");
    }
    return text;
  } finally {
    clearTimeout(timer);
  }
}

async function checkExit() {
  if (!port) {
    connect();
    return;
  }
  if (inFlight) {
    return;
  }
  inFlight = true;
  const checkedAt = new Date().toISOString();
  let lastError = "all verifier endpoints failed";
  try {
    for (const url of ENDPOINTS) {
      try {
        const ip = await fetchAddress(url);
        port.postMessage({
          type: "result",
          ip,
          endpoint: url,
          checked_at: checkedAt
        });
        return;
      } catch (error) {
        lastError = String(error && error.message ? error.message : error);
      }
    }
    port.postMessage({
      type: "result",
      ip: null,
      endpoint: null,
      error: lastError,
      checked_at: checkedAt
    });
  } finally {
    inFlight = false;
  }
}

connect();
void checkExit();
setInterval(() => {
  if (!port) {
    connect();
  }
}, 15000);
