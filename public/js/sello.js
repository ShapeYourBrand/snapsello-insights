/**
 * SnapSello Insights - Tracking Script v4.0.0
 * Secure proxy ingestion, batched, loss-resistant, non-crashing
 * Events are sent to the ingest proxy — no Tinybird credentials in client code
 */
(function () {
  'use strict';

  // ----- CONFIG -----
  const SCRIPT = document.currentScript || null;
  const SITE_KEY = (SCRIPT && SCRIPT.dataset && SCRIPT.dataset.siteKey) ? SCRIPT.dataset.siteKey : null;

  // Ingest proxy endpoint (Supabase Edge Function — no tokens exposed)
  const INGEST_URL = 'https://ewtfljjajczhdcpztlvv.supabase.co/functions/v1/ingest';

  // Timers & keys
  const SESSION_TIMEOUT = 30 * 60 * 1000;
  const BATCH_DELAY_MS = 900;
  const PAGEVIEW_THROTTLE_MS = 60000;
  const BUFFER_KEY = 'snp_buffer';
  const VID_KEY = 'snp_vid';
  const SID_KEY = 'snp_sid';
  const SID_TOUCH_KEY = 'snp_last_activity';

  if (!SITE_KEY) return;

  // ----- BLOCKED HOSTS CHECK -----
  const BLOCKED_HOSTS = ["localhost","127.0.0.1","0.0.0.0","::1","lovable.dev","lovable.app","webflow.io","framer.ai","framer.website","bubbleapps.io","wixsite.com","editor.wix.com","manage.wix.com","squarespace.com","ghost.io","notion.site","notion.so","typedream.site","typedream.app","tilde.app","vercel.app","netlify.app","pages.dev","github.io","repl.co","repl.run","webstudio.is","teleporthq.io","spline.design","10web.site","mixo.io","bookmark.com","leia.com","cursor.sh","cursor.so","stackblitz.io","codesandbox.io","gitpod.io","codespaces.dev","val.run","railway.app","onrender.com","fly.dev","ngrok.io","loca.lt","localtunnel.me","tunnelto.dev","cloudflared.com"];
  const BLOCKED_WILDCARDS = ["*.lovable.dev","*.lovable.app","*.webflow.io","*.framer.ai","*.framer.website","*.bubbleapps.io","*.squarespace.com","*.ghost.io","*.notion.site","*.notion.so","*.typedream.site","*.typedream.app","*.tilde.app","*.vercel.app","*.netlify.app","*.pages.dev","*.github.io","*.repl.co","*.repl.run","*.webstudio.is","*.teleporthq.io","*.spline.design","*.10web.site","*.mixo.io","*.bookmark.com","*.leia.com","*.cursor.sh","*.cursor.so","*.stackblitz.io","*.codesandbox.io","*.gitpod.io","*.codespaces.dev","*.val.run","*.railway.app","*.onrender.com","*.fly.dev","*.ngrok.io","*.loca.lt","*.localtunnel.me","*.tunnelto.dev","*.cloudflared.com"];

  function shouldIgnoreHost(h) {
    if (!h) return true;
    var hostname = h.toLowerCase().trim();
    if (BLOCKED_HOSTS.includes(hostname)) return true;
    for (var i = 0; i < BLOCKED_WILDCARDS.length; i++) {
      var pattern = BLOCKED_WILDCARDS[i];
      if (!pattern.startsWith('*.')) continue;
      var domain = pattern.slice(2);
      if (hostname === domain || hostname.endsWith('.' + domain)) return true;
    }
    if (/^192\.168\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
    if (/^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
    if (/^172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
    return false;
  }

  // Environment guards
  try {
    var host = location.hostname;
    if (location.protocol === 'file:') return;
    if (shouldIgnoreHost(host)) return;
  } catch (e) { return; }

  // Bot guard
  try {
    var ua = navigator.userAgent || '';
    if (/(bot|crawler|spider|scraper|headless|selenium|puppeteer|playwright|phantom|slurp|mediapartners|adsbot|googlebot|bingbot|yandex|baidu|duckduckbot|facebookexternalhit|twitterbot|linkedinbot|whatsapp|telegrambot|discordbot|slackbot|pingdom|uptimerobot|semrush|ahrefs|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|anthropic|chatgpt|applebot|archive\.org|ia_archiver|curl|wget|httpie|python-requests|go-http|java\/|libwww|prerender|screaming|sitebulb|lighthouse)/i.test(ua)) return;
  } catch (e) { /* ignore */ }

  // ----- UA DETECTION -----
  function detectBrowser(ua) {
    try {
      if (/edg\//i.test(ua)) return 'edge';
      if (/opr\//i.test(ua) || /opera/i.test(ua)) return 'opera';
      if ((/chrome|crios/i.test(ua)) && !/edg/i.test(ua)) return 'chrome';
      if (/firefox|fxios/i.test(ua)) return 'firefox';
      if (/safari/i.test(ua) && !/chrome|crios/i.test(ua)) return 'safari';
    } catch (e) {}
    return 'other';
  }

  function detectDevice(ua) {
    try {
      if (/mobile|android.*phone|iphone|ipod/i.test(ua)) return 'mobile';
      if (/tablet|ipad|android(?!.*mobile)/i.test(ua)) return 'tablet';
    } catch (e) {}
    return 'desktop';
  }

  function detectOS(ua) {
    try {
      if (/windows/i.test(ua)) return 'Windows';
      if (/macintosh|mac os x/i.test(ua)) return 'macOS';
      if (/linux/i.test(ua) && !/android/i.test(ua)) return 'Linux';
      if (/android/i.test(ua)) return 'Android';
      if (/iphone|ipad|ipod/i.test(ua)) return 'iOS';
      if (/cros/i.test(ua)) return 'ChromeOS';
    } catch (e) {}
    return 'Other';
  }

  var detectedBrowser = detectBrowser(ua);
  var detectedDevice = detectDevice(ua);
  var detectedOS = detectOS(ua);

  // ----- UTIL -----
  var safeLS = {
    get: function(k) { try { return localStorage.getItem(k); } catch(e) { return null; } },
    set: function(k, v) { try { localStorage.setItem(k, v); } catch(e) {} }
  };
  var safeSS = {
    get: function(k) { try { return sessionStorage.getItem(k); } catch(e) { return null; } },
    set: function(k, v) { try { sessionStorage.setItem(k, v); } catch(e) {} }
  };

  function uuid() {
    try {
      if (crypto && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
    } catch(e) {}
    return (Date.now().toString(36) + Math.random().toString(36).slice(2));
  }

  function nowMs() { try { return Date.now(); } catch(e) { return (new Date()).getTime(); } }

  function formatTimestamp(ms) {
    var d = new Date(ms);
    return d.getUTCFullYear() + '-' +
      String(d.getUTCMonth() + 1).padStart(2, '0') + '-' +
      String(d.getUTCDate()).padStart(2, '0') + ' ' +
      String(d.getUTCHours()).padStart(2, '0') + ':' +
      String(d.getUTCMinutes()).padStart(2, '0') + ':' +
      String(d.getUTCSeconds()).padStart(2, '0');
  }

  // ----- ID & SESSION -----
  function getVisitorId() {
    var vid = safeLS.get(VID_KEY);
    if (!vid) { vid = uuid(); safeLS.set(VID_KEY, vid); }
    return vid;
  }

  function getSessionId() {
    var last = parseInt(safeSS.get(SID_TOUCH_KEY) || '0', 10);
    var sid = safeSS.get(SID_KEY);
    var t = nowMs();
    if (!sid || !last || (t - last) > SESSION_TIMEOUT) {
      sid = 's_' + uuid();
      safeSS.set(SID_KEY, sid);
    }
    safeSS.set(SID_TOUCH_KEY, String(t));
    return sid;
  }

  // ----- QUEUE & BUFFER -----
  var q = [];
  var flushTimer = null;

  function loadBuffer() {
    try {
      var raw = safeLS.get(BUFFER_KEY) || '[]';
      var arr = JSON.parse(raw);
      return Array.isArray(arr) ? arr : [];
    } catch(e) { return []; }
  }
  function saveBuffer(events) {
    try {
      var capped = events.slice(-100);
      safeLS.set(BUFFER_KEY, JSON.stringify(capped));
    } catch(e) {}
  }

  // Drain buffered events from past failures
  try {
    q.unshift.apply(q, loadBuffer());
    saveBuffer([]);
  } catch(e) {}

  // ----- EVENT CAPTURE -----
  var lastPV = { url: null, ts: 0 };
  var currentDomain = '';
  try { currentDomain = location.hostname || ''; } catch(e) {}

  function buildEvent(action) {
    var pathname = '/', href = '', ref = '';
    try { pathname = location.pathname || '/'; href = location.href || ''; ref = document.referrer || ''; } catch(e) {}

    return {
      timestamp: formatTimestamp(nowMs()),
      action: action,
      version: '1',
      visitor_id: getVisitorId(),
      session_id: getSessionId(),
      tenant_id: SITE_KEY,
      domain: currentDomain,
      payload: JSON.stringify({
        location: '',
        referrer: ref,
        pathname: pathname,
        href: href,
        current_domain: currentDomain,
        device: detectedDevice,
        browser: detectedBrowser,
        os: detectedOS,
        language: (navigator.language || ''),
        viewport_width: (window.innerWidth || 0),
        viewport_height: (window.innerHeight || 0),
        timezone: (function() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch(e) { return ''; } })()
      })
    };
  }

  function track(action) {
    try {
      q.push(buildEvent(action));
      scheduleFlush();
    } catch(e) { /* never throw into page */ }
  }

  function trackPageview() {
    try {
      var u = location.href;
      var t = nowMs();
      if (u === lastPV.url && (t - lastPV.ts) < PAGEVIEW_THROTTLE_MS) return;
      track('page_hit');
      lastPV = { url: u, ts: t };
    } catch(e) { /* ignore */ }
  }

  // Goal & outbound
  function rootDomain(h) {
    var p = (h || '').split('.');
    return p.length >= 2 ? p.slice(-2).join('.') : h;
  }

  try {
    document.addEventListener('click', function(e) {
      try {
        var el = e.target && (e.target.closest && (e.target.closest('[data-snp-goal]') || e.target.closest('a')));
        if (!el) return;

        if (el.dataset && el.dataset.snpGoal) {
          track('custom');
        }

        if (el.tagName === 'A' && el.href) {
          try {
            var link = new URL(el.href, location.href);
            if (link.protocol === 'http:' || link.protocol === 'https:') {
              if (rootDomain(link.hostname) !== rootDomain(location.hostname)) {
                track('custom');
              }
            }
          } catch(e) {}
        }
      } catch(e) {}
    }, true);
  } catch(e) { /* ignore */ }

  // Engagement ping at 30s
  try { setTimeout(function() { track('custom'); }, 30000); } catch(e) {}

  // Public API (backward compatible)
  function loom(method, data) {
    try {
      if (method === 'pageview') trackPageview();
      else if (method === 'identify' && data) track('custom');
      else if (method === 'custom' && data) track('custom');
    } catch(e) {}
  }
  try { window.empirebeam = window.sello = window.snapsello = loom; } catch(e) {}

  // ----- FLUSH LOGIC -----
  function scheduleFlush() {
    try {
      clearTimeout(flushTimer);
      flushTimer = setTimeout(function() { sendBatch('timer'); }, BATCH_DELAY_MS);
    } catch(e) {}
  }

  function sendBatch(reason) {
    if (!q.length) return;

    var batch = q.splice(0, q.length);

    try {
      // NDJSON format for the ingest proxy
      var ndjson = batch.map(function(evt) { return JSON.stringify(evt); }).join('\n');

      var doFetch = function() {
        return fetch(INGEST_URL, {
          method: 'POST',
          body: ndjson,
          keepalive: true,
          mode: 'cors',
          headers: { 'Content-Type': 'text/plain' }
        }).then(function(res) {
          if (!res.ok && res.status >= 500) {
            return new Promise(function(r) { setTimeout(r, 500); }).then(function() {
              return fetch(INGEST_URL, {
                method: 'POST',
                body: ndjson,
                keepalive: true,
                mode: 'cors',
                headers: { 'Content-Type': 'text/plain' }
              });
            });
          }
        }).catch(function() {
          saveBuffer(loadBuffer().concat(batch));
        });
      };

      if (reason === 'final') {
        var queued = false;
        try {
          if (navigator.sendBeacon) {
            try {
              queued = navigator.sendBeacon(INGEST_URL, new Blob([ndjson], { type: 'text/plain' }));
            } catch(e) {}
          }
        } catch(e) {}
        if (!queued) doFetch();
      } else {
        doFetch();
      }
    } catch(e) {
      saveBuffer(loadBuffer().concat(batch));
    }
  }

  // Final flushes
  var finalFlush = function() { try { sendBatch('final'); } catch(e) {} };
  try {
    document.addEventListener('visibilitychange', function() {
      try { if (document.visibilityState === 'hidden') finalFlush(); } catch(e) {}
    });
    window.addEventListener('pagehide', finalFlush, true);
    window.addEventListener('beforeunload', finalFlush);
  } catch(e) {}

  // SPA support
  try {
    var _ps = history.pushState, _rs = history.replaceState;
    var navTimer = null;
    function navFlush() {
      try {
        clearTimeout(navTimer);
        navTimer = setTimeout(trackPageview, 180);
      } catch(e) {}
    }
    history.pushState = function() { try { _ps.apply(history, arguments); } catch(e) {} navFlush(); };
    history.replaceState = function() { try { _rs.apply(history, arguments); } catch(e) {} navFlush(); };
    window.addEventListener('popstate', navFlush);
    window.addEventListener('hashchange', navFlush);
  } catch(e) {}

  // Initial pageview
  try { trackPageview(); } catch(e) {}

})();
