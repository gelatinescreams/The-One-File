(function(){
  window.COLLAB_MODE = true;

  var origGetItem = localStorage.getItem.bind(localStorage);
  var origSetItem = localStorage.setItem.bind(localStorage);
  var origRemoveItem = localStorage.removeItem.bind(localStorage);
  var blockedKeys = ['topology', 'autosave', 'savedState', 'nodeData', 'edgeData', 'canvasState', 'lastState', 'PAGE_STATE', 'theonefile'];

  function isBlockedKey(key) {
    if (!key) return false;
    var lk = key.toLowerCase();
    for (var i = 0; i < blockedKeys.length; i++) {
      if (lk.indexOf(blockedKeys[i].toLowerCase()) !== -1) return true;
    }
    return false;
  }

  localStorage.getItem = function(key) {
    if (window.COLLAB_MODE && isBlockedKey(key)) {
      return null;
    }
    return origGetItem(key);
  };

  localStorage.setItem = function(key, value) {
    if (window.COLLAB_MODE && isBlockedKey(key)) {
      return;
    }
    return origSetItem(key, value);
  };

  localStorage.removeItem = function(key) {
    if (window.COLLAB_MODE && isBlockedKey(key)) return;
    return origRemoveItem(key);
  };

  var origOpen = indexedDB.open.bind(indexedDB);
  indexedDB.open = function(name) {
    if (window.COLLAB_MODE && name && name.toLowerCase().indexOf('theonefile') !== -1) {
      var fakeRequest = {
        result: null,
        error: null,
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
        onblocked: null,
        readyState: 'done',
        transaction: null,
        source: null
      };
      setTimeout(function() {
        if (fakeRequest.onerror) fakeRequest.onerror(new Event('error'));
      }, 0);
      return fakeRequest;
    }
    return origOpen.apply(indexedDB, arguments);
  };

  window.__collabSuppressWelcome = true;
  new MutationObserver(function(mutations) {
    if (!window.__collabSuppressWelcome) return;
    for (var i = 0; i < mutations.length; i++) {
      var el = mutations[i].target;
      if (el.id === 'welcome-modal' && el.classList.contains('active')) {
        el.classList.remove('active');
      }
    }
  }).observe(document.documentElement, { subtree: true, attributes: true, attributeFilter: ['class'] });
})();

(function(){
  var checkInterval = setInterval(function(){
    if(typeof NODE_DATA !== 'undefined'){
      clearInterval(checkInterval);
      window.__collabGetVar = function(name) {
        try {
          switch(name) {
            case 'NODE_DATA': return NODE_DATA;
            case 'EDGE_DATA': return EDGE_DATA;
            case 'RECT_DATA': return RECT_DATA;
            case 'TEXT_DATA': return TEXT_DATA;
            case 'EDGE_LEGEND': return EDGE_LEGEND;
            case 'ZONE_LEGEND': return typeof ZONE_LEGEND !== 'undefined' ? ZONE_LEGEND : {};
            case 'ZONE_PRESETS': return typeof ZONE_PRESETS !== 'undefined' ? ZONE_PRESETS : {};
            case 'PAGE_STATE': return PAGE_STATE;
            case 'savedPositions': return savedPositions;
            case 'savedSizes': return savedSizes;
            case 'savedStyles': return savedStyles;
            case 'savedStyleSets': return typeof savedStyleSets !== 'undefined' ? savedStyleSets : {};
            case 'canvasState': return canvasState;
            case 'isDraggingSelection': return typeof isDraggingSelection !== 'undefined' ? isDraggingSelection : false;
            case 'documentTabs': return documentTabs;
            case 'currentTabIndex': return currentTabIndex;
            case 'auditLog': return auditLog;
            case 'autoPingEnabled': return typeof autoPingEnabled !== 'undefined' ? autoPingEnabled : false;
            case 'autoPingInterval': return typeof autoPingInterval !== 'undefined' ? autoPingInterval : 5000;
            case 'savedTopologyView': return typeof savedTopologyView !== 'undefined' ? savedTopologyView : null;
            case 'encryptedSections': return typeof encryptedSections !== 'undefined' ? encryptedSections : {};
            case 'iconCache': return typeof IconLibrary !== 'undefined' ? IconLibrary.iconCache : {};
            case 'ANIM_SETTINGS': return typeof ANIM_SETTINGS !== 'undefined' ? ANIM_SETTINGS : null;
            case 'rollbackVersions': return typeof rollbackVersions !== 'undefined' ? rollbackVersions : [];
            case 'CUSTOM_LANG': return typeof CUSTOM_LANG !== 'undefined' ? CUSTOM_LANG : null;
            case 'IMAGE_DATA': return typeof IMAGE_DATA !== 'undefined' ? IMAGE_DATA : { list: [] };
            case 'checkNodeStatus': return typeof checkNodeStatus !== 'undefined' ? checkNodeStatus : undefined;
            case 'checkAllNodesStatus': return typeof checkAllNodesStatus !== 'undefined' ? checkAllNodesStatus : undefined;
            case 'updatePingIndicator': return typeof updatePingIndicator !== 'undefined' ? updatePingIndicator : undefined;
            case 'updatePingStatusDisplay': return typeof updatePingStatusDisplay !== 'undefined' ? updatePingStatusDisplay : undefined;
            case 'forgeTheTopology': return typeof forgeTheTopology !== 'undefined' ? forgeTheTopology : undefined;
            case 'currentNodeId': return typeof currentNodeId !== 'undefined' ? currentNodeId : undefined;
            case 'pushUndo': return typeof pushUndo !== 'undefined' ? pushUndo : undefined;
            case 'activeLayers': return typeof activeLayers !== 'undefined' && activeLayers ? Array.from(activeLayers) : [];
            case 'applyLayerFilter': return typeof applyLayerFilter !== 'undefined' ? applyLayerFilter : undefined;
            case 'isNodeVisible': return typeof isNodeVisible !== 'undefined' ? isNodeVisible : undefined;
            case 'RECORDING_STATE': return typeof RECORDING_STATE !== 'undefined' ? RECORDING_STATE : null;
            case 'startRecording': return typeof startRecording !== 'undefined' ? startRecording : undefined;
            case 'stopRecording': return typeof stopRecording !== 'undefined' ? stopRecording : undefined;
            case 'playRecording': return typeof playRecording !== 'undefined' ? playRecording : undefined;
            case 'pauseRecording': return typeof pauseRecording !== 'undefined' ? pauseRecording : undefined;
            case 'seekRecording': return typeof seekRecording !== 'undefined' ? seekRecording : undefined;
            case 'startStepRecording': return typeof startStepRecording !== 'undefined' ? startStepRecording : undefined;
            case 'stopStepRecording': return typeof stopStepRecording !== 'undefined' ? stopStepRecording : undefined;
            case 'captureStepFrame': return typeof captureStepFrame !== 'undefined' ? captureStepFrame : undefined;
            case 'selectRecording': return typeof selectRecording !== 'undefined' ? selectRecording : undefined;
            case 'renderRecordingsList': return typeof renderRecordingsList !== 'undefined' ? renderRecordingsList : undefined;
            default: return undefined;
          }
        } catch(e) { return undefined; }
      };
      window.__collabSetVar = function(name, value) {
        try {
          switch(name) {
            case 'NODE_DATA': NODE_DATA = value; return true;
            case 'EDGE_DATA': EDGE_DATA = value; return true;
            case 'RECT_DATA': RECT_DATA = value; return true;
            case 'TEXT_DATA': TEXT_DATA = value; return true;
            case 'EDGE_LEGEND': EDGE_LEGEND = value; return true;
            case 'ZONE_LEGEND': if(typeof ZONE_LEGEND !== 'undefined') ZONE_LEGEND = value; return true;
            case 'ZONE_PRESETS': if(typeof ZONE_PRESETS !== 'undefined') ZONE_PRESETS = value; return true;
            case 'savedPositions': savedPositions = value; return true;
            case 'savedSizes': savedSizes = value; return true;
            case 'savedStyles': savedStyles = value; return true;
            case 'savedStyleSets': if(typeof savedStyleSets !== 'undefined') savedStyleSets = value; return true;
            case 'auditLog': auditLog = value; return true;
            case 'documentTabs': documentTabs = value; return true;
            case 'currentTabIndex': currentTabIndex = value; return true;
            case 'autoPingEnabled': if(typeof autoPingEnabled !== 'undefined') autoPingEnabled = value; return true;
            case 'autoPingInterval': if(typeof autoPingInterval !== 'undefined') autoPingInterval = value; return true;
            case 'savedTopologyView': if(typeof savedTopologyView !== 'undefined') savedTopologyView = value; return true;
            case 'encryptedSections': if(typeof encryptedSections !== 'undefined') encryptedSections = value; return true;
            case 'iconCache': if(typeof IconLibrary !== 'undefined') IconLibrary.iconCache = value; return true;
            case 'ANIM_SETTINGS': if(typeof ANIM_SETTINGS !== 'undefined') { Object.assign(ANIM_SETTINGS, value); return true; } return false;
            case 'rollbackVersions': if(typeof rollbackVersions !== 'undefined') { rollbackVersions = value; return true; } return false;
            case 'CUSTOM_LANG': CUSTOM_LANG = value; if(typeof LANG !== 'undefined' && typeof DEFAULT_LANG !== 'undefined' && value) { LANG = deepMerge(DEFAULT_LANG, value); } return true;
            case 'PAGE_STATE': if(typeof PAGE_STATE !== 'undefined') { Object.assign(PAGE_STATE, value); return true; } return false;
            case 'IMAGE_DATA': if(typeof IMAGE_DATA !== 'undefined') { IMAGE_DATA = value; if(typeof renderCanvasImages === 'function') renderCanvasImages(); return true; } return false;
            default: return false;
          }
        } catch(e) { return false; }
      };
    }
  }, 50);
})();

'@collab-undo-helpers-start';
var CU_SEP = '\u001f';
var CU_UNDO_SCHEMA = { maps: ['nodes', 'positions', 'sizes', 'styles', 'legend'], lists: ['edges', 'rects', 'texts'] };
var CU_SYNC_SCHEMA = { maps: ['nodeData', 'nodePositions', 'nodeSizes', 'nodeStyles', 'edgeLegend'], lists: ['edgeData', 'rectData', 'textData', 'imageData'] };
function cuJ(v) { return v === undefined ? '\u0000' : JSON.stringify(v); }
function cuIsObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
function cuItems(state, coll, isList) {
  var o = state && state[coll];
  if (isList) {
    var m = {};
    ((o && Array.isArray(o.list)) ? o.list : []).forEach(function (it) { if (it && it.id != null) m[String(it.id)] = it; });
    return m;
  }
  return cuIsObj(o) ? o : {};
}
function collabKeyDiff(a, b, schema, out) {
  schema.maps.map(function (c) { return [c, false]; }).concat(schema.lists.map(function (c) { return [c, true]; })).forEach(function (cl) {
    var c = cl[0], ia = cuItems(a, c, cl[1]), ib = cuItems(b, c, cl[1]), seen = {};
    Object.keys(ia).concat(Object.keys(ib)).forEach(function (id) {
      if (seen[id]) return; seen[id] = 1;
      var x = ia[id], y = ib[id];
      if ((x === undefined) !== (y === undefined)) { out.add(c + CU_SEP + id + CU_SEP); return; }
      if (cuJ(x) === cuJ(y)) return;
      if (!cuIsObj(x) || !cuIsObj(y)) { out.add(c + CU_SEP + id + CU_SEP + '*'); return; }
      var fs = {};
      Object.keys(x).concat(Object.keys(y)).forEach(function (f) {
        if (fs[f]) return; fs[f] = 1;
        if (cuJ(x[f]) !== cuJ(y[f])) out.add(c + CU_SEP + id + CU_SEP + f);
      });
    });
  });
  return out;
}
function collabKeyValue(state, key, schema) {
  var p = key.split(CU_SEP), c = p[0], id = p[1], f = p[2];
  var it = cuItems(state, c, schema.lists.indexOf(c) !== -1)[id];
  if (f === '') return it === undefined ? '\u0000' : '1';
  if (f === '*') return cuJ(it);
  return cuIsObj(it) ? cuJ(it[f]) : '\u0000';
}
function collabKeyApply(live, target, keys, schema) {
  var clone = function (o) { return o === undefined ? undefined : JSON.parse(JSON.stringify(o)); };
  var out = clone(live) || {};
  var setItem = function (c, isList, id, val) {
    if (isList) {
      if (!cuIsObj(out[c]) || !Array.isArray(out[c].list)) out[c] = Object.assign({}, out[c] || {}, { list: [] });
      var list = out[c].list, idx = -1;
      for (var i = 0; i < list.length; i++) if (list[i] && String(list[i].id) === id) { idx = i; break; }
      if (val === undefined) { if (idx >= 0) list.splice(idx, 1); }
      else if (idx >= 0) list[idx] = val; else list.push(val);
    } else {
      if (!cuIsObj(out[c])) out[c] = {};
      if (val === undefined) delete out[c][id]; else out[c][id] = val;
    }
  };
  var ks = Array.from(keys).sort(function (x, y) { return (x.split(CU_SEP)[2] === '' ? 0 : 1) - (y.split(CU_SEP)[2] === '' ? 0 : 1); });
  ks.forEach(function (k) {
    var p = k.split(CU_SEP), c = p[0], id = p[1], f = p[2];
    var isList = schema.lists.indexOf(c) !== -1;
    if (schema.maps.indexOf(c) === -1 && !isList) return;
    var t = cuItems(target, c, isList)[id];
    if (f === '' || f === '*') { setItem(c, isList, id, clone(t)); return; }
    var l = cuItems(out, c, isList)[id];
    if (!cuIsObj(l) || !cuIsObj(t)) return;
    if (Object.prototype.hasOwnProperty.call(t, f)) l[f] = clone(t[f]); else delete l[f];
  });
  return out;
}
'@collab-undo-helpers-end';

(function(){
  var iv = setInterval(function(){
    if (typeof NODE_DATA === 'undefined' || typeof restoreState !== 'function' || typeof pushUndo !== 'function' ||
        typeof captureState !== 'function' || typeof undoStack === 'undefined') return;
    clearInterval(iv);
    var meta = new WeakMap();
    var tabOf = new WeakMap();
    var curTab = function () { try { return currentTabIndex; } catch (e) { return 0; } };
    var lastSynced = captureState();
    var lastTab = curTab();
    var topOf = function (s) { return s.length ? s[s.length - 1] : null; };
    var touchedOf = function (snap) { var t = meta.get(snap); if (!t) { t = new Set(); meta.set(snap, t); } return t; };
    var seal = function () {
      var top = topOf(undoStack);
      var now = captureState();
      if (top && curTab() === lastTab && tabOf.get(top) === lastTab) collabKeyDiff(lastSynced, now, CU_UNDO_SCHEMA, touchedOf(top));
      lastSynced = now; lastTab = curTab();
    };
    window.__collabUndoSeal = function () { try { seal(); } catch (e) {} };
    window.__collabUndoResync = function () { try { lastSynced = captureState(); lastTab = curTab(); } catch (e) {} };

    var origPush = pushUndo;
    pushUndo = function (action) {
      try { seal(); } catch (e) {}
      var before = undoStack.length ? undoStack[undoStack.length - 1] : null;
      var r = origPush.apply(this, arguments);
      var after = topOf(undoStack);
      if (after && after !== before) { meta.set(after, new Set()); tabOf.set(after, curTab()); lastSynced = captureState(); lastTab = curTab(); }
      return r;
    };
    window.pushUndo = pushUndo;

    var origRestore = restoreState;
    restoreState = function (target) {
      try {
        var sameTab = (tabOf.has(target) ? tabOf.get(target) : curTab()) === curTab();
        if (sameTab && lastTab === curTab()) collabKeyDiff(lastSynced, captureState(), CU_UNDO_SCHEMA, touchedOf(target));
        var touched = sameTab ? meta.get(target) : new Set();
        if (!touched) touched = new Set();
        var merged = collabKeyApply(captureState(), target, touched, CU_UNDO_SCHEMA);
        [topOf(undoStack), topOf(redoStack)].forEach(function (s) { if (s && s !== target && !meta.get(s)) { meta.set(s, new Set(touched)); tabOf.set(s, curTab()); } });
        origRestore.call(this, merged);
        lastSynced = captureState(); lastTab = curTab();
        return;
      } catch (e) {
        return origRestore.call(this, target);
      }
    };
    window.restoreState = restoreState;
  }, 50);
})();

window.__collabKeys = { diff: collabKeyDiff, value: collabKeyValue, apply: collabKeyApply, SYNC: CU_SYNC_SCHEMA };

(function(){
  '@collab-handler-shim:start';
  function tokenize(src) {
    var out = [];
    var i = 0;
    while (i < src.length) {
      var c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (src.substr(i, 2) === '=>') { out.push({ t: 'op', v: '=>' }); i += 2; continue; }
      if (/[0-9]/.test(c) || (c === '-' && /[0-9]/.test(src[i + 1] || ''))) {
        var m = /^-?\d+(\.\d+)?/.exec(src.slice(i));
        out.push({ t: 'num', v: parseFloat(m[0]) }); i += m[0].length; continue;
      }
      if (c === "'" || c === '"') {
        var j = i + 1, s = '';
        while (j < src.length && src[j] !== c) {
          if (src[j] === '\\') { s += src[j + 1]; j += 2; continue; }
          s += src[j]; j++;
        }
        if (j >= src.length) throw new Error('unterminated string');
        out.push({ t: 'str', v: s }); i = j + 1; continue;
      }
      if (/[A-Za-z_$]/.test(c)) {
        var w = /^[A-Za-z_$][\w$]*/.exec(src.slice(i))[0];
        out.push({ t: 'id', v: w }); i += w.length; continue;
      }
      if ('.()[];,='.indexOf(c) !== -1) { out.push({ t: 'op', v: c }); i++; continue; }
      throw new Error('unsupported character ' + c);
    }
    return out;
  }

  function parseHandler(src) {
    var toks = tokenize(src);
    var p = 0;
    function peek(v) { var t = toks[p]; return t && (v === undefined || t.v === v) ? t : null; }
    function eat(v) { var t = toks[p]; if (!t || (v !== undefined && t.v !== v)) throw new Error('expected ' + v); p++; return t; }
    function primary() {
      var t = eat();
      if (t.t === 'num' || t.t === 'str') return function () { return t.v; };
      if (t.t === 'id') {
        if (t.v === 'true') return function () { return true; };
        if (t.v === 'false') return function () { return false; };
        if (t.v === 'null') return function () { return null; };
        var name = t.v;
        return function (ctx) {
          if (name === 'this') return ctx.self;
          if (name === 'event') return ctx.event;
          if (ctx.locals && Object.prototype.hasOwnProperty.call(ctx.locals, name)) return ctx.locals[name];
          return window[name];
        };
      }
      if (t.v === '(') { var e = expr(); eat(')'); return e; }
      throw new Error('unexpected token');
    }
    function postfix() {
      var node = primary();
      var ref = null;
      for (;;) {
        if (peek('.')) {
          eat('.');
          var prop = eat().v;
          (function (obj, key) { ref = { obj: obj, key: function () { return key; } }; node = function (ctx) { var o = obj(ctx); return o == null ? undefined : o[key]; }; })(node, prop);
        } else if (peek('[')) {
          eat('[');
          var k = expr();
          eat(']');
          (function (obj, keyFn) { ref = { obj: obj, key: keyFn }; node = function (ctx) { var o = obj(ctx); return o == null ? undefined : o[keyFn(ctx)]; }; })(node, k);
        } else if (peek('(')) {
          eat('(');
          var args = [];
          if (!peek(')')) { args.push(expr()); while (peek(',')) { eat(','); args.push(expr()); } }
          eat(')');
          (function (fnNode, callRef, argNodes) {
            node = function (ctx) {
              var vals = argNodes.map(function (a) { return a(ctx); });
              if (callRef) {
                var o = callRef.obj(ctx);
                var f = o == null ? undefined : o[callRef.key(ctx)];
                if (typeof f !== 'function') throw new Error('not a function');
                return f.apply(o, vals);
              }
              var g = fnNode(ctx);
              if (typeof g !== 'function') throw new Error('not a function');
              return g.apply(window, vals);
            };
          })(node, ref, args);
          ref = null;
        } else break;
      }
      node.ref = ref;
      return node;
    }
    function assign() {
      var left = postfix();
      if (peek('=')) {
        eat('=');
        var target = left.ref;
        if (!target) throw new Error('bad assignment');
        var right = assign();
        return function (ctx) { var o = target.obj(ctx); var v = right(ctx); if (o != null) o[target.key(ctx)] = v; return v; };
      }
      return left;
    }
    function expr() {
      if (toks[p] && toks[p].t === 'id' && toks[p + 1] && toks[p + 1].v === '=>') {
        var param = eat().v;
        eat('=>');
        var body = assign();
        return function (ctx) {
          return function (arg) {
            var locals = Object.assign({}, ctx.locals || {});
            locals[param] = arg;
            return body({ self: ctx.self, event: ctx.event, locals: locals });
          };
        };
      }
      return assign();
    }
    function statement() {
      if (peek('if')) {
        eat('if'); eat('(');
        var cond = expr();
        eat(')');
        var then = statement();
        return function (ctx) { if (cond(ctx)) then(ctx); };
      }
      return expr();
    }
    var stmts = [];
    while (p < toks.length) {
      if (peek(';')) { eat(';'); continue; }
      stmts.push(statement());
      if (p < toks.length) eat(';');
    }
    return function (self, event) {
      var ctx = { self: self, event: event, locals: null };
      for (var i = 0; i < stmts.length; i++) stmts[i](ctx);
    };
  }
  '@collab-handler-shim:end';

  var allow = { exact: {}, patterns: [] };
  try {
    var cfgEl = document.getElementById('csp-handlers');
    var cfg = cfgEl ? JSON.parse(cfgEl.textContent || '{}') : {};
    (cfg.exact || []).forEach(function (s) { allow.exact[s] = true; });
    allow.patterns = (cfg.patterns || []).map(function (s) { try { return new RegExp(s); } catch (e) { return null; } }).filter(Boolean);
  } catch (e) {}

  function allowed(src) {
    if (allow.exact[src] === true) return true;
    for (var i = 0; i < allow.patterns.length; i++) if (allow.patterns[i].test(src)) return true;
    return false;
  }

  var compiled = {};
  function compile(src) {
    if (Object.prototype.hasOwnProperty.call(compiled, src)) return compiled[src];
    var fn = null;
    try { fn = parseHandler(src); } catch (e) { fn = null; }
    compiled[src] = fn;
    return fn;
  }

  var PREFIX = 'data-collab-on';
  var bound = typeof WeakMap === 'function' ? new WeakMap() : null;

  function bind(el, type, src) {
    var fn = compile(src);
    if (!fn) return false;
    var seen = bound && bound.get(el);
    if (!seen) { seen = {}; if (bound) bound.set(el, seen); }
    if (seen[type] === src) return true;
    if (seen[type]) el.removeEventListener(type, seen[type + ':fn']);
    var listener = function (ev) {
      try { fn(el, ev); } catch (err) { console.error('[Collab] handler failed:', err); }
    };
    seen[type] = src;
    seen[type + ':fn'] = listener;
    el.addEventListener(type, listener);
    return true;
  }

  function convert(el) {
    if (!el || el.nodeType !== 1 || !el.attributes) return;
    var found = [];
    for (var i = 0; i < el.attributes.length; i++) {
      var n = el.attributes[i].name;
      if (n.indexOf(PREFIX) === 0 && n.length > PREFIX.length) found.push([n, n.slice(PREFIX.length), false]);
      else if (n.length > 2 && n.charCodeAt(0) === 111 && n.charCodeAt(1) === 110) found.push([n, n.slice(2), true]);
    }
    found.forEach(function (f) {
      var src = el.getAttribute(f[0]);
      if (src === null || !allowed(src)) return;
      if (!bind(el, f[1], src)) return;
      if (f[2]) { el.removeAttribute(f[0]); el.setAttribute(PREFIX + f[1], src); }
    });
  }

  function convertTree(root) {
    if (!root || root.nodeType !== 1) return;
    convert(root);
    var all = root.getElementsByTagName('*');
    for (var i = 0; i < all.length; i++) convert(all[i]);
  }

  function restoreHandlers(html) {
    return String(html).replace(/(\s)data-collab-on([a-z]+)=/g, '$1on$2=');
  }

  window.__collabHandlerShim = { parse: parseHandler, allowed: allowed, convertTree: convertTree, restore: restoreHandlers };

  new MutationObserver(function (mutations) {
    for (var i = 0; i < mutations.length; i++) {
      var m = mutations[i];
      for (var j = 0; j < m.addedNodes.length; j++) convertTree(m.addedNodes[j]);
    }
  }).observe(document.documentElement, { subtree: true, childList: true });
  document.addEventListener('DOMContentLoaded', function () { convertTree(document.documentElement); });
})();
