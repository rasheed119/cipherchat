// Where the API + WebSocket server lives.
// When the app is served by that server itself (Render, or `npm start` locally)
// it talks to its own origin. Anywhere else (e.g. the Vercel static build) it
// uses the hosted server below.
(function () {
  var h = location.hostname;
  var sameOrigin = h === 'localhost' || h === '127.0.0.1' || /\.onrender\.com$/.test(h);
  window.CIPHERCHAT_API = sameOrigin ? '' : 'https://cipherchat-relay-3tkd.onrender.com';
})();
