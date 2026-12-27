/* Conexão reserva para iPad antigo (iOS 9 a 13), que não faz a conexão direta (WebRTC).
   Os dois lados conversam por um retransmissor público (MQTT sobre WebSocket). Tudo vai criptografado
   com uma chave tirada do código do iPad: o retransmissor não lê o roteiro.
   Escrito em JavaScript antigo (ES5) de propósito: este arquivo roda no iOS 9. Precisa de nacl.min.js antes. */
(function (raiz) {
  'use strict';
  // Os certificados destes dois são aceitos pelo iOS 9
  var SERVIDORES = ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt'];
  var VOLTAS = 2000; // encarece tentar adivinhar o código
  var nacl = raiz.nacl;

  function bytes(s) {
    var u;
    try { u = unescape(encodeURIComponent(s)); }
    catch (e) { u = unescape(encodeURIComponent(s.replace(/[\uD800-\uDFFF]/g, '?'))); }
    var b = new Uint8Array(u.length);
    for (var i = 0; i < u.length; i++) b[i] = u.charCodeAt(i);
    return b;
  }
  function texto(b) {
    var p = [];
    for (var i = 0; i < b.length; i += 8192) p.push(String.fromCharCode.apply(null, b.subarray(i, i + 8192)));
    return decodeURIComponent(escape(p.join('')));
  }
  function hex(b) { var s = ''; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; }
  function sorteio(n) { return hex(nacl.randomBytes(n)); }

  function chaves(codigo) {
    var h = nacl.hash(bytes('teleprompter-rele-v1:' + codigo));
    for (var i = 0; i < VOLTAS; i++) h = nacl.hash(h);
    return { topico: 'tpx1/' + hex(h.subarray(0, 16)), chave: new Uint8Array(h.subarray(32, 64)) };
  }

  // ---- Cliente MQTT 3.1.1 mínimo (só o necessário: entrar, assinar, enviar, receber) ----
  function campo(s) { var b = bytes(s), r = new Uint8Array(b.length + 2); r[0] = b.length >> 8; r[1] = b.length & 255; r.set(b, 2); return r; }
  function pacote(tipo, partes) {
    var n = 0, i;
    for (i = 0; i < partes.length; i++) n += partes[i].length;
    var tam = [], x = n;
    do { var d = x % 128; x = Math.floor(x / 128); if (x) d |= 128; tam.push(d); } while (x);
    var r = new Uint8Array(1 + tam.length + n), p = 1 + tam.length;
    r[0] = tipo; r.set(tam, 1);
    for (i = 0; i < partes.length; i++) { r.set(partes[i], p); p += partes[i].length; }
    return r;
  }
  function mqtt(url, topico, ao) {
    var ws, resto = new Uint8Array(0), pronto = false, fim = false, visto = Date.now(), relogio;
    function acabou() {
      if (fim) return;
      fim = true; pronto = false;
      clearInterval(relogio);
      try { ws.close(); } catch (e) {}
      ao.caiu();
    }
    function trata(tipo, corpo) {
      if (tipo === 2) {
        if (corpo[1] !== 0) { acabou(); return; }
        ws.send(pacote(0x82, [new Uint8Array([0, 1]), campo(topico), new Uint8Array([0])]).buffer);
      } else if (tipo === 9) {
        if (corpo[2] === 128) { acabou(); return; }
        pronto = true; ao.pronto();
      } else if (tipo === 3) {
        var t = (corpo[0] << 8) | corpo[1];
        ao.chegou(corpo.subarray(2 + t));
      }
    }
    // Um quadro do WebSocket pode trazer meio pacote ou vários: junta e separa
    function recebe(novo) {
      visto = Date.now();
      var b = novo;
      if (resto.length) { b = new Uint8Array(resto.length + novo.length); b.set(resto, 0); b.set(novo, resto.length); }
      var p = 0;
      while (!fim && b.length - p >= 2) {
        var n = 0, m = 1, q = p + 1, d = 128, lidos = 0;
        while ((d & 128) && q < b.length && lidos < 4) { d = b[q++]; n += (d & 127) * m; m *= 128; lidos++; }
        if (d & 128) { if (lidos >= 4) { acabou(); return; } break; }
        if (n > 4000000) { acabou(); return; }
        if (b.length < q + n) break;
        var tipo = b[p] >> 4, corpo = b.subarray(q, q + n);
        p = q + n;
        try { trata(tipo, corpo); } catch (e) { /* pacote estranho: ignora só ele */ }
      }
      resto = p < b.length ? new Uint8Array(b.subarray(p)) : new Uint8Array(0);
    }
    try { ws = new WebSocket(url, 'mqtt'); }
    catch (e) {
      fim = true; setTimeout(ao.caiu, 0);
      return { envia: function () { return false; }, fecha: function () {}, pronto: function () { return false; } };
    }
    ws.binaryType = 'arraybuffer';
    ws.onopen = function () {
      ws.send(pacote(0x10, [campo('MQTT'), new Uint8Array([4, 2, 0, 60]), campo('tpx' + sorteio(9))]).buffer);
    };
    ws.onmessage = function (e) { recebe(new Uint8Array(e.data)); };
    ws.onclose = acabou;
    ws.onerror = acabou;
    relogio = setInterval(function () {
      var parado = Date.now() - visto;
      if (parado > (pronto ? 50000 : 12000)) { acabou(); return; }
      if (pronto && parado > 15000) { try { ws.send(new Uint8Array([0xC0, 0]).buffer); } catch (e) {} }
    }, 5000);
    return {
      pronto: function () { return pronto; },
      envia: function (t, dados) {
        if (!pronto || ws.readyState !== 1) return false;
        try { ws.send(pacote(0x30, [campo(t), dados]).buffer); return true; } catch (e) { return false; }
      },
      fecha: function () { if (fim) return; fim = true; pronto = false; clearInterval(relogio); try { ws.close(); } catch (e) {} }
    };
  }

  // ---- Envelope criptografado ----
  function fecha(k, obj) {
    var nonce = nacl.randomBytes(24), c = nacl.secretbox(bytes(JSON.stringify(obj)), nonce, k.chave);
    var r = new Uint8Array(24 + c.length);
    r.set(nonce, 0); r.set(c, 24);
    return r;
  }
  function abre(k, b) {
    if (b.length < 41) return null;
    var a = nacl.secretbox.open(new Uint8Array(b.subarray(24)), new Uint8Array(b.subarray(0, 24)), k.chave);
    if (!a) return null;
    try { var o = JSON.parse(texto(a)); return o && typeof o === 'object' ? o : null; } catch (e) { return null; }
  }
  var ordem = 0;
  function proximo() { ordem = Math.max(ordem + 1, Date.now()); return ordem; }

  // Lado do computador: fica nos dois servidores e responde por onde o iPad chamou.
  // ao.chegou(dev, mensagem)
  function central(codigo, ao) {
    var k = chaves(codigo), linhas = [], vivo = true, ipads = {};
    function liga(i, espera) {
      linhas[i] = mqtt(SERVIDORES[i], k.topico + '/c', {
        pronto: function () { espera = 3000; },
        caiu: function () { if (vivo) setTimeout(function () { if (vivo) liga(i, Math.min(30000, espera * 2)); }, espera); },
        chegou: function (b) {
          var o = abre(k, b);
          if (!vivo || !o || typeof o.d !== 'string' || !/^[A-Z0-9]{6,12}$/.test(o.d) || !o.m || typeof o.m !== 'object') return;
          var c = ipads[o.d];
          if (c && c.s === o.s && !(o.n > c.n)) return; // repetida
          ipads[o.d] = { s: o.s, n: o.n, i: i };
          ao.chegou(o.d, o.m);
        }
      });
    }
    for (var i = 0; i < SERVIDORES.length; i++) liga(i, 3000);
    return {
      envia: function (dev, m) {
        var c = ipads[dev];
        return !!(c && linhas[c.i] && linhas[c.i].envia(k.topico + '/i/' + dev, fecha(k, { s: c.s, n: proximo(), m: m })));
      },
      fecha: function () { vivo = false; for (var j = 0; j < linhas.length; j++) if (linhas[j]) linhas[j].fecha(); }
    };
  }

  // Lado do iPad: usa um servidor por vez e troca se o computador não responder.
  // ao.chegou(mensagem) e ao.mudou(situacao): 'ligando' | 'procurando' | 'conectado' | 'caiu'
  function ipad(codigo, dev, ao) {
    var k = chaves(codigo), linha = null, qual = 0, vivo = true, sessao = sorteio(6), ultimo = 0;
    var resposta = 0, desde = 0, situacao = '', religa = 0;
    function muda(s) { if (s !== situacao) { situacao = s; ao.mudou(s); } }
    function envia(m) { return !!(linha && linha.envia(k.topico + '/c', fecha(k, { d: dev, s: sessao, n: proximo(), m: m }))); }
    function liga() {
      if (!vivo) return;
      clearTimeout(religa);
      if (linha) linha.fecha();
      desde = Date.now(); resposta = 0;
      linha = mqtt(SERVIDORES[qual], k.topico + '/i/' + dev, {
        pronto: function () { desde = Date.now(); if (situacao !== 'caiu') muda('procurando'); envia({ t: 'oi' }); },
        caiu: function () {
          if (!vivo) return;
          muda(situacao === 'conectado' || situacao === 'caiu' ? 'caiu' : 'ligando');
          qual = (qual + 1) % SERVIDORES.length;
          clearTimeout(religa);
          religa = setTimeout(liga, 1500);
        },
        chegou: function (b) {
          var o = abre(k, b);
          if (!vivo || !o || o.s !== sessao || !(o.n > ultimo) || !o.m || typeof o.m !== 'object') return;
          ultimo = o.n; resposta = Date.now();
          muda('conectado');
          ao.chegou(o.m);
        }
      });
    }
    var relogio = setInterval(function () {
      if (!linha || !linha.pronto()) return;
      var agora = Date.now();
      if (resposta ? agora - resposta > 11000 : agora - desde > 8000) {
        muda(resposta || situacao === 'caiu' ? 'caiu' : 'procurando');
        qual = (qual + 1) % SERVIDORES.length;
        liga();
        return;
      }
      envia(resposta ? { t: 'ping' } : { t: 'oi' });
    }, 2500);
    muda('ligando');
    liga();
    return {
      envia: envia,
      acorda: function () { if (vivo && (!linha || !linha.pronto() || (resposta && Date.now() - resposta > 6000))) liga(); },
      fecha: function () { vivo = false; clearInterval(relogio); clearTimeout(religa); if (linha) linha.fecha(); }
    };
  }

  // Marca curta do roteiro: o iPad compara com a do computador para saber se está com o texto certo
  function versao(roteiro) {
    var t = roteiro.id + '\n' + roteiro.text, h = 5381;
    for (var i = 0; i < t.length; i++) h = ((h * 33) ^ t.charCodeAt(i)) >>> 0;
    return h.toString(36) + '.' + t.length;
  }

  raiz.TPRele = { central: central, ipad: ipad, versao: versao };
})(window);
