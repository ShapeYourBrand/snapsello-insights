/**
 * SnapSello Insights - Tracking Script v4.1.0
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

  // ----- EVENT IDS -----
  function newEventId() {
    try {
      if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
    } catch(e) {}
    var s = '';
    for (var i = 0; i < 32; i++) s += Math.floor(Math.random() * 16).toString(16);
    return s;
  }

  // ----- UTM CAPTURE -----
  // Capture UTMs on first hit; persist for the session so subsequent
  // pageviews on the same visit retain attribution.
  var UTM_KEYS = ['utm_source','utm_medium','utm_campaign','utm_term','utm_content'];
  var UTM_SS_KEY = 'snp_utm';
  function captureUtms() {
    try {
      var qs = (location.search || '').replace(/^\?/, '');
      if (!qs) return readUtms();
      var params = new URLSearchParams(qs);
      var found = {};
      var any = false;
      for (var i = 0; i < UTM_KEYS.length; i++) {
        var k = UTM_KEYS[i];
        var v = params.get(k);
        if (v) { found[k] = String(v).slice(0, 200); any = true; }
      }
      if (any) {
        try { sessionStorage.setItem(UTM_SS_KEY, JSON.stringify(found)); } catch(e) {}
        return found;
      }
      return readUtms();
    } catch(e) { return {}; }
  }
  function readUtms() {
    try {
      var raw = sessionStorage.getItem(UTM_SS_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch(e) { return {}; }
  }
  var capturedUtms = captureUtms();

  // ----- ATTRIBUTION (first touch + last non-direct touch) -----
  // Stored in localStorage for 30 days, matching the visitor id lifetime.
  var ATTR_KEY = 'snp_attr';
  var ATTR_TTL_MS = 30 * 24 * 60 * 60 * 1000;

  function hostOf(u) {
    try { return new URL(u).hostname.toLowerCase().replace(/^www\./, ''); } catch (e) { return ''; }
  }

  function deriveTouch() {
    var ref = '', path = '/';
    try { ref = document.referrer || ''; path = location.pathname || '/'; } catch (e) {}
    var refHost = hostOf(ref);
    var selfHost = '';
    try { selfHost = (location.hostname || '').toLowerCase().replace(/^www\./, ''); } catch (e) {}
    if (refHost && (refHost === selfHost || /(^|\.)stripe\.com$/.test(refHost))) { ref = ''; refHost = ''; }

    var source = capturedUtms.utm_source || refHost || 'direct';
    var medium = capturedUtms.utm_medium || (refHost ? 'referral' : 'none');
    return {
      source: String(source).slice(0, 120),
      medium: String(medium).slice(0, 120),
      campaign: capturedUtms.utm_campaign ? String(capturedUtms.utm_campaign).slice(0, 120) : null,
      referrer: refHost || null,
      landing_page: String(path).slice(0, 200),
      ts: nowMs()
    };
  }

  function readAttr() {
    try {
      var raw = safeLS.get(ATTR_KEY);
      if (!raw) return null;
      var obj = JSON.parse(raw);
      if (!obj || !obj.first) return null;
      if (obj.first.ts && (nowMs() - obj.first.ts) > ATTR_TTL_MS) return null;
      return obj;
    } catch (e) { return null; }
  }

  var attribution = null;
  function initAttribution() {
    try {
      var touch = deriveTouch();
      var stored = readAttr();
      var isDirect = touch.source === 'direct' && !touch.campaign;
      var next;
      if (!stored) {
        next = { first: touch, last: touch };
      } else {
        next = { first: stored.first, last: (isDirect && stored.last) ? stored.last : touch };
      }
      safeLS.set(ATTR_KEY, JSON.stringify(next));
      attribution = next;
    } catch (e) { attribution = null; }
  }




  // ----- ENGAGEMENT TIME -----
  // Accumulate ms while the tab is visible. Flushed with final event.
  var engagementMs = 0;
  var lastVisibleAt = (typeof document !== 'undefined' && document.visibilityState === 'visible') ? nowMs() : 0;
  try {
    document.addEventListener('visibilitychange', function() {
      try {
        var t = nowMs();
        if (document.visibilityState === 'visible') {
          lastVisibleAt = t;
        } else if (lastVisibleAt) {
          engagementMs += Math.max(0, t - lastVisibleAt);
          lastVisibleAt = 0;
        }
      } catch(e) {}
    });
  } catch(e) {}
  function currentEngagementMs() {
    var total = engagementMs;
    if (lastVisibleAt) total += Math.max(0, nowMs() - lastVisibleAt);
    return total;
  }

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

  // Attribution needs safeLS/nowMs, so it is initialised here.
  initAttribution();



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

  // Sanitize user-supplied goal properties: max 10 keys, primitive values,
  // key/value length capped. Never throws into the host page.
  function cleanGoalProps(props) {
    try {
      if (!props || typeof props !== 'object') return null;
      var out = {}, n = 0;
      for (var k in props) {
        if (!Object.prototype.hasOwnProperty.call(props, k)) continue;
        if (n >= 10) break;
        var v = props[k];
        if (v === null || v === undefined) continue;
        var t = typeof v;
        if (t !== 'string' && t !== 'number' && t !== 'boolean') continue;
        out[String(k).slice(0, 40)] = t === 'string' ? v.slice(0, 120) : v;
        n++;
      }
      return n ? out : null;
    } catch(e) { return null; }
  }

  function buildEvent(action, extra) {
    var pathname = '/', href = '', ref = '';
    try { pathname = location.pathname || '/'; href = location.href || ''; ref = document.referrer || ''; } catch(e) {}
    // Scrub payment portal referrers (Stripe checkout/billing) — not real referral sources
    try {
      if (ref) {
        var refHost = new URL(ref).hostname.toLowerCase();
        if (/(^|\.)stripe\.com$/.test(refHost)) ref = '';
      }
    } catch(e) {}

    return {
      timestamp: formatTimestamp(nowMs()),
      // Stable unique id, generated once and kept through every retry so a
      // redelivered batch is never stored or billed twice.
      event_id: newEventId(),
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
        timezone: (function() { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch(e) { return ''; } })(),
        utm_source: capturedUtms.utm_source || null,
        utm_medium: capturedUtms.utm_medium || null,
        utm_campaign: capturedUtms.utm_campaign || null,
        utm_term: capturedUtms.utm_term || null,
        utm_content: capturedUtms.utm_content || null,
        engagement_ms: currentEngagementMs(),
        attribution_first: (attribution && attribution.first) ? attribution.first : null,
        attribution_last: (attribution && attribution.last) ? attribution.last : null,

        goal_name: (extra && extra.goal_name) ? String(extra.goal_name).slice(0, 60) : null,
        goal_properties: (extra && extra.goal_properties) ? extra.goal_properties : null
      })
    };
  }

  function track(action, extra) {
    try {
      q.push(buildEvent(action, extra));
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

        // One click = one billable event. The click id lets the server drop
        // the outbound half when the same click already fired a named goal.
        var clickId = newEventId();

        if (el.dataset && el.dataset.snpGoal) {
          // data-snp-goal="signup" names the goal (bare attribute still works),
          // data-snp-goal-plan="pro" becomes a goal property { plan: 'pro' }.
          var gName = String(el.dataset.snpGoal || '').trim();
          var gProps = {};
          try {
            for (var dk in el.dataset) {
              if (dk === 'snpGoal') continue;
              if (dk.indexOf('snpGoal') !== 0) continue;
              var propKey = dk.slice(7);
              propKey = propKey.charAt(0).toLowerCase() + propKey.slice(1);
              if (propKey) gProps[propKey] = el.dataset[dk];
            }
          } catch(e) {}
          track('goal', { goal_name: gName || 'unnamed', goal_properties: cleanGoalProps(gProps), click_id: clickId });
        }

        if (el.tagName === 'A' && el.href) {
          try {
            var link = new URL(el.href, location.href);
            if (link.protocol === 'http:' || link.protocol === 'https:') {
              if (rootDomain(link.hostname) !== rootDomain(location.hostname)) {
                track('outbound', { click_id: clickId });
              }
            }
          } catch(e) {}
        }
      } catch(e) {}
    }, true);
  } catch(e) { /* ignore */ }

  // Engagement ping at 30s
  try { setTimeout(function() { track('engagement'); }, 30000); } catch(e) {}

  // Public API (backward compatible)
  // snapsello('pageview')
  // snapsello('goal', 'signup', { plan: 'pro' })   -- explicit form
  // snapsello('signup', { plan: 'pro' })           -- shorthand: any unknown
  //                                                   method name is a goal
  function loom(method, data, extraProps) {
    try {
      if (method === 'pageview') { trackPageview(); return; }
      if (method === 'goal') {
        track('goal', {
          goal_name: (typeof data === 'string' && data.trim()) ? data.trim() : 'unnamed',
          goal_properties: cleanGoalProps(typeof data === 'string' ? extraProps : data)
        });
        return;
      }
      if (method === 'identify' || method === 'custom') { track('custom'); return; }
      if (typeof method === 'string' && method.trim()) {
        track('goal', { goal_name: method.trim(), goal_properties: cleanGoalProps(data) });
      }
    } catch(e) {}
  }
  // Attach the visitor id at checkout so revenue can be attributed:
  //   window.snapsello.visitorId()  ->  the persistent visitor id
  //   window.snapsello.attribution() -> { first, last } touch snapshots
  try {
    loom.visitorId = function() { try { return getVisitorId(); } catch(e) { return null; } };
    loom.sessionId = function() { try { return getSessionId(); } catch(e) { return null; } };
    loom.attribution = function() { return attribution; };
  } catch(e) {}
  try { window.empirebeam = window.sello = window.snapsello = loom; } catch(e) {}


  // ----- FLUSH LOGIC -----
  function scheduleFlush() {
    try {
      clearTimeout(flushTimer);
      flushTimer = setTimeout(function() { sendBatch('timer'); }, BATCH_DELAY_MS);
    } catch(e) {}
  }

  // Server rejects anything over 64KB, so never send more than 56KB per request.
  var MAX_REQUEST_BYTES = 56 * 1024;

  function sendChunk(batch, reason) {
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

  function sendBatch(reason) {
    if (!q.length) return;

    var batch = q.splice(0, q.length);
    var chunk = [];
    var size = 0;
    for (var i = 0; i < batch.length; i++) {
      var line = '';
      try { line = JSON.stringify(batch[i]); } catch(e) { continue; }
      if (line.length > MAX_REQUEST_BYTES) continue; // single oversized event: drop
      if (size + line.length + 1 > MAX_REQUEST_BYTES && chunk.length) {
        sendChunk(chunk, reason);
        chunk = [];
        size = 0;
      }
      chunk.push(batch[i]);
      size += line.length + 1;
    }
    if (chunk.length) sendChunk(chunk, reason);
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
