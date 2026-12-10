// Where the WebSocket relay lives.
// When the app is served by the relay itself (Render, or `npm start` locally),
// it talks to its own origin. Anywhere else (e.g. the Vercel static build) it
// uses the hosted relay below.
(function () {
  var h = location.hostname;
  var sameOrigin = h === 'localhost' || h === '127.0.0.1' || /\.onrender\.com$/.test(h);
  window.CIPHERCHAT_RELAY = sameOrigin ? '' : 'wss://cipherchat-relay-3tkd.onrender.com/ws';
})();
