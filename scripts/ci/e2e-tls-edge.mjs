import http from "node:http";
import https from "node:https";
// RFC 9110 section 7.6.1: connection options belong to one hop only.
export function endToEndHeaders(headers){
  const copy={...headers};
  const nominated=String(copy.connection??"").split(",").map(x=>x.trim().toLowerCase()).filter(Boolean);
  for(const key of [...nominated,"connection","keep-alive","proxy-connection","proxy-authenticate",
    "proxy-authorization","te","trailer","transfer-encoding","upgrade"])delete copy[key];
  return copy;
}
export function createTlsEdge({privateTlsKey,certificate,getPort,getCollector,connections,persistentClient=false}) {
  const server=https.createServer(
    { key: privateTlsKey, cert: certificate },
    (request, response) => {
      const oppPort=getPort();
      const phase = getCollector()?.start(performance.now());
      connections.observe("clientToEdge",request.socket);
      const headers = {
        ...(persistentClient?endToEndHeaders(request.headers):request.headers),
        // Preserve the public TLS authority for the same-origin POST
        // contract; other fixture routes retain their historical Host.
        host: request.method === "POST" && request.url === "/account/password/upgrade"
          ? request.headers.host : `127.0.0.1:${oppPort}`,
        "x-forwarded-for": request.socket.remoteAddress,
      };
      if(persistentClient)headers.connection="close";
      const forwarded = http.request({
        hostname: "127.0.0.1",
        port: oppPort,
        method: request.method,
        path: request.url,
        headers,
        // In the experimental concurrent-read E2E, Beast explicitly sends
        // Connection: close. Use a fresh upstream socket to exclude stale
        // pooled-socket races, without changing the existing Agent behavior
        // in the default E2E or pinned comparative benchmark workload.
        ...(persistentClient || process.env.OPENPROOF_EXPERIMENTAL_NATIVE_ACCOUNT_CONNECTIONS === "1"
          ? { agent: false } : {}),
      }, (upstream) => {
        if (phase) phase.headers(performance.now());
        const responseHeaders = persistentClient?endToEndHeaders(upstream.headers):{...upstream.headers};
        if(persistentClient){
          // Only successful, length-delimited responses may retain the TLS hop.
          // Preserve close on unknown framing or incomplete/error responses.
          if(upstream.statusCode!==200 || !/^\d+$/.test(String(responseHeaders["content-length"]??"")))
            response.setHeader("connection","close");
          upstream.once("error",()=>response.destroy());
          upstream.once("aborted",()=>response.destroy());
        }
        responseHeaders["strict-transport-security"] = "max-age=31536000";
        response.writeHead(upstream.statusCode, responseHeaders);
        upstream.pipe(response);
      });
      // Record protocol phase without recording any request/response bytes.
      // A reset during TCP connection differs from one after the request
      // has been completely flushed to the Beast listener.
      let upstreamConnected = false;
      let upstreamRequestSent = false;
      forwarded.once("socket", (socket) => {
        connections.observe("edgeToOpp",socket);
        if (!socket.connecting) upstreamConnected = true;
        else socket.once("connect", () => { upstreamConnected = true; });
      });
      forwarded.once("finish", () => {
        upstreamRequestSent = true;
        if (phase) phase.sent(performance.now());
      });
      if (phase) response.once("finish", () => phase.finish(performance.now()));
      forwarded.on("error", (error) => {
        // Expose ONLY a fixed allow-list of transport error categories in
        // this disposable local test proxy. Never include raw socket error
        // messages, request URLs, headers, OAuth codes or cookie material.
        const permitted = new Set([
          "ECONNRESET", "ECONNREFUSED", "EPIPE", "ETIMEDOUT",
          "EHOSTUNREACH", "ENETUNREACH", "ERR_STREAM_PREMATURE_CLOSE",
        ]);
        const category = permitted.has(error?.code) ? error.code : "OTHER";
        const stage = !upstreamConnected ? "connect"
          : !upstreamRequestSent ? "send" : "response";
        if(persistentClient && response.headersSent){response.destroy();return;}
        if (!response.headersSent) response.writeHead(502, {
          ...(persistentClient?{connection:"close"}:{}),
          "content-type": "text/plain",
          "x-openproof-e2e-upstream-failure": category,
          "x-openproof-e2e-upstream-stage": stage,
        });
        response.end("identity upstream unavailable");
      });
      if(persistentClient)response.once("close",()=>{if(!response.writableFinished)forwarded.destroy();});
      request.pipe(forwarded);
    },
  );
  if(persistentClient){server.keepAliveTimeout=5000;server.maxRequestsPerSocket=256;}
  return server;
}
