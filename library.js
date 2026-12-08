'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', {fatal: true});
  const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  let key = null, generation = 0, previewURL = null, catalog = [], busy = false;
  const downloadURLs = new Set();
  const login = $('login'), password = $('password'), unlock = $('unlock');
  const viewer = $('viewer');
  // Chromium's native embedded PDF viewer may be blocked by strict CSP.
  const externalPDF = /Android|iPhone|iPad|iPod|Chrome|Chromium|CriOS|Edg|OPR|SamsungBrowser/i.test(navigator.userAgent) && !/Firefox|FxiOS/i.test(navigator.userAgent);

  async function get(path, type) {
    const response = await fetch(path, {cache: 'no-store', credentials: 'omit'});
    if (!response.ok) throw new Error('HTTP ' + response.status);
    return type === 'json' ? response.json() : new Uint8Array(await response.arrayBuffer());
  }
  async function derive(pw, envelope) {
    const base = await crypto.subtle.importKey('raw', encoder.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2', hash:'SHA-256', salt:from64(envelope.salt), iterations:envelope.iterations},
      base, {name:'AES-GCM', length:256}, false, ['decrypt']);
  }
  async function decrypt(k, bytes, context) {
    if (bytes.length < 28) throw new Error('Invalid encrypted data');
    return crypto.subtle.decrypt({name:'AES-GCM', iv:bytes.subarray(0,12), tagLength:128,
      additionalData:encoder.encode('publication-library-v1:' + context)}, k, bytes.subarray(12));
  }
  function clearPreview() {
    $('preview').removeAttribute('src');
    $('preview').hidden = true;
    $('open-tab').removeAttribute('href');
    $('pdf-fallback').hidden = true;
    viewer.classList.remove('external-pdf');
    $('save').removeAttribute('href');
    $('viewer-title').textContent = 'PDF preview';
    if (previewURL) URL.revokeObjectURL(previewURL);
    previewURL = null;
  }
  function lock() {
    generation++;
    clearFlashcards();
    key = null; catalog = []; busy = false;
    $('search').value = ''; $('regions').replaceChildren(); $('empty').hidden = true;
    if (viewer.open) viewer.close();
    clearPreview();
    for (const url of downloadURLs) URL.revokeObjectURL(url);
    downloadURLs.clear();
    $('articles').replaceChildren();
    $('count').textContent = '';
    $('article-status').textContent = '';
    $('library').hidden = true;
    $('locked').hidden = false;
    $('login-status').textContent = '';
    password.value = '';
    unlock.disabled = false;
    password.focus();
  }
  function para(parent, text, cls) {
    if (!text) return;
    const p = document.createElement('p'); p.className = cls; p.textContent = text; parent.append(p);
  }
  function render() {
    const query = $('search').value.trim().toLocaleLowerCase();
    const entries = catalog.filter(e => [e.group,e.title,e.filename,e.authors,e.journal,e.year,e.doi].join(' ').toLocaleLowerCase().includes(query));
    $('articles').replaceChildren(); $('regions').replaceChildren();
    $('count').textContent = query ? `${entries.length} of ${catalog.length} readings` : `${catalog.length} readings`;
    $('empty').hidden = entries.length !== 0;
    const groups = new Map();
    for (const entry of entries) {
      const group = entry.group || 'OTHER READINGS';
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push(entry);
    }
    let index = 0;
    for (const [group, items] of groups) {
      const section = document.createElement('section'); section.className = 'region'; section.id = `region-${++index}`;
      const heading = document.createElement('h2'); heading.textContent = group;
      const count = document.createElement('span'); count.textContent = items.length; heading.append(count); section.append(heading);
      const link = document.createElement('a'); link.href = '#' + section.id; link.textContent = group; $('regions').append(link);
      const list = document.createElement('ul'); section.append(list);
      for (const entry of items) {
        const li = document.createElement('li'); li.className = 'reading';
        const info = document.createElement('div'); info.className = 'reading-info';
        para(info, entry.title, 'article-title');
        const meta = [entry.authors, entry.journal, entry.year, entry.page > 1 ? `PDF page ${entry.page}` : '', Number.isFinite(entry.size) ? `${(entry.size/1048576).toFixed(1)} MiB` : ''].filter(Boolean).join(' · ');
        para(info, meta, 'meta'); li.append(info);
        const actions = document.createElement('div'); actions.className = 'actions';
        for (const mode of ['View PDF', 'Download PDF']) {
          const button = document.createElement('button'); button.type = 'button'; button.className = mode === 'View PDF' ? 'open' : 'secondary';
          button.textContent = mode === 'View PDF' ? 'Open' : 'Download'; button.disabled = busy;
          button.setAttribute('aria-label', button.textContent + ' ' + entry.title);
          button.addEventListener('click', () => openArticle(entry, mode, button)); actions.append(button);
        }
        li.append(actions); list.append(li);
      }
      $('articles').append(section);
    }
  }
  function setBusy(value) {
    busy = value;
    for (const button of $('articles').querySelectorAll('button')) button.disabled = value;
  }
  async function fetchArticle(entry, current) {
    // Legacy, single-file libraries remain readable.
    if (entry.chunks === undefined) return get('files/' + entry.id + '.bin');
    const chunkSize = 20 * 1024 * 1024;
    if (!Number.isSafeInteger(entry.encrypted_size) || entry.encrypted_size < 28 ||
        !Number.isSafeInteger(entry.chunks) || entry.chunks !== Math.ceil(entry.encrypted_size / chunkSize)) {
      throw new Error('Invalid article metadata');
    }
    const encrypted = new Uint8Array(entry.encrypted_size);
    for (let i = 0; i < entry.chunks; i++) {
      if (current !== generation) throw new Error('Library locked');
      $('article-status').textContent = `Retrieving PDF (${i + 1}/${entry.chunks})…`;
      const part = await get('files/' + entry.id + '.' + String(i).padStart(4, '0') + '.bin');
      const offset = i * chunkSize;
      if (part.length !== Math.min(chunkSize, encrypted.length - offset)) throw new Error('Invalid chunk length');
      encrypted.set(part, offset);
    }
    return encrypted;
  }
  async function openArticle(entry, mode, button) {
    const current = generation, activeKey = key;
    if (!activeKey || busy || !/^[0-9a-f]{32}$/.test(entry.id)) return;
    setBusy(true);
    $('article-status').textContent = 'Decrypting PDF…';
    try {
      const encrypted = await fetchArticle(entry, current);
      if (current !== generation || !key) return;
      $('article-status').textContent = 'Decrypting PDF…';
      const plaintext = await decrypt(activeKey, encrypted, entry.id);
      if (current !== generation || !key) return;
      const blob = new Blob([plaintext], {type:'application/pdf'});
      new Uint8Array(plaintext).fill(0);
      const url = URL.createObjectURL(blob);
      if (mode === 'View PDF') {
        clearPreview(); previewURL = url;
        $('viewer-title').textContent = entry.title;
        const page = Number.isSafeInteger(entry.page) && entry.page > 0 ? entry.page : 1;
        $('open-tab').href = url + '#page=' + page;
        viewer.classList.toggle('external-pdf', externalPDF);
        $('pdf-fallback').hidden = !externalPDF;
        $('preview').hidden = externalPDF;
        if (!externalPDF) $('preview').src = url + '#page=' + page;
        $('page-note').textContent = page > 1 ? `Requested opening page: ${page}. If you download the PDF, navigate to this page manually.` : '';
        $('save').href = url; $('save').download = entry.filename;
        if (!viewer.open) viewer.showModal();
      } else {
        downloadURLs.add(url);
        const a = document.createElement('a'); a.href = url; a.download = entry.filename;
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => { URL.revokeObjectURL(url); downloadURLs.delete(url); }, 60000);
      }
      $('article-status').textContent = '';
    } catch (e) {
      if (current === generation) $('article-status').textContent = 'Unable to open this PDF. Reload the page and try again.';
    } finally { if (current === generation) setBusy(false); }
  }

  // Study decks use a distinct authenticated encryption context, but the same key as the library.
  let decks = [], deck = null, order = [], position = 0, revealed = false;
  let ratings = new Map(), reviewOnly = false;
  function clearFlashcards() {
    decks = []; deck = null; order = []; position = 0; revealed = false; ratings.clear(); reviewOnly = false;
    $('fc-deck').replaceChildren(); $('fc-content').replaceChildren(); $('fc-note').textContent = '';
    $('fc-study').hidden = true; $('fc-status').textContent = 'Loading flashcards…';
    $('fc-direction').value = 'date';
  }
  async function loadFlashcards(k, current) {
    try {
      const response = await fetch('flashcards.json', {cache:'no-store', credentials:'omit'});
      if (current !== generation || !key) return;
      if (response.status === 404) { $('fc-status').textContent = 'No flashcards have been added yet.'; return; }
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const envelope = await response.json();
      if (envelope.version !== 1) throw new Error('Invalid flashcard envelope');
      const plain = await decrypt(k, from64(envelope.payload), 'flashcards');
      let data;
      try { data = JSON.parse(decoder.decode(plain)); } finally { new Uint8Array(plain).fill(0); }
      if (current !== generation || !key) return;
      if (data.version !== 1 || !Array.isArray(data.decks) || !data.decks.length || !data.decks.every(d => typeof d.id === 'string' && typeof d.title === 'string' && Array.isArray(d.cards) && d.cards.length && d.cards.every(c => typeof c.date === 'string' && Array.isArray(c.facts) && c.facts.length && c.facts.every(f => typeof f === 'string')))) throw new Error('Invalid flashcard data');
      decks = data.decks;
      $('fc-deck').replaceChildren(...decks.map((d,i) => {const option = document.createElement('option'); option.value = String(i); option.textContent = d.title; return option;}));
      $('fc-status').textContent = ''; $('fc-study').hidden = false;
      selectDeck();
    } catch (e) {
      if (current === generation && key) $('fc-status').textContent = 'Unable to load flashcards. Check that the encrypted flashcards.json matches this library.';
    }
  }
  function selectDeck() {
    deck = decks[Number($('fc-deck').value)];
    if (!deck) return;
    $('fc-note').textContent = deck.note || '';
    resetOrder();
  }
  function ratingKey(i) { return JSON.stringify([deck.id, $('fc-direction').value, i]); }
  function known(i) { return ratings.get(ratingKey(i)) === true; }
  function resetOrder() {
    if (!deck) return;
    order = deck.cards.map((_,i)=>i); position = 0; revealed = false; reviewOnly = false; renderFlashcard();
  }
  function renderFlashcard() {
    if (!deck) return;
    const total = deck.cards.length, learned = deck.cards.filter((_,i)=>known(i)).length;
    const remaining = total-learned, hasCard = order.length > 0;
    $('fc-score').textContent = `${learned} / ${total} known`;
    $('fc-progress').max = total; $('fc-progress').value = learned;
    $('fc-position').textContent = hasCard ? `Card ${position+1} of ${order.length}${reviewOnly?' · Review':''}` : 'Review complete';
    $('fc-prev').disabled = position===0 || !hasCard;
    $('fc-next').disabled = position>=order.length-1 || !hasCard;
    $('fc-known').disabled = $('fc-missed').disabled = !hasCard || !revealed;
    $('fc-review').disabled = remaining===0;
    $('fc-card').disabled = !hasCard;
    const content = $('fc-content'); content.replaceChildren(); content.classList.remove('fc-date');
    if (!hasCard) { $('fc-side').textContent = ''; content.textContent = 'All cards marked known.'; $('fc-hint').textContent = 'Reset to start again.'; return; }
    const index = order[position], card = deck.cards[index];
    const dateSide = ($('fc-direction').value === 'date') !== revealed;
    $('fc-side').textContent = (dateSide ? 'DATE' : 'HISTORICAL EVENTS') + (revealed ? ' · ANSWER' : ' · QUESTION');
    if (dateSide) {content.textContent = card.date; content.classList.add('fc-date');}
    else for (const fact of card.facts) {const span = document.createElement('span'); span.className='fc-fact'; span.textContent=fact; content.append(span);}
    $('fc-hint').textContent = revealed ? 'Click to return to question' : 'Click to reveal answer';
    $('fc-card').setAttribute('aria-label', revealed ? 'Return to question' : 'Reveal answer');
  }
  function moveCard(delta) { if (!deck || !order.length) return; position = Math.max(0, Math.min(order.length-1, position+delta)); revealed = false; renderFlashcard(); }
  function rate(value) {
    if (!deck || !revealed || !order.length) return;
    ratings.set(ratingKey(order[position]),value);
    if (reviewOnly && value) { order.splice(position,1); position = Math.max(0, Math.min(position,order.length-1)); }
    else if (position < order.length-1) position++;
    revealed=false; renderFlashcard();
  }
  $('fc-deck').addEventListener('change',selectDeck);
  $('fc-direction').addEventListener('change',resetOrder);
  $('fc-card').addEventListener('click',()=>{if(order.length){revealed=!revealed;renderFlashcard();}});
  $('fc-prev').addEventListener('click',()=>moveCard(-1)); $('fc-next').addEventListener('click',()=>moveCard(1));
  $('fc-known').addEventListener('click',()=>rate(true)); $('fc-missed').addEventListener('click',()=>rate(false));
  $('fc-shuffle').addEventListener('click',()=>{for(let i=order.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[order[i],order[j]]=[order[j],order[i]];}position=0;revealed=false;renderFlashcard();});
  $('fc-review').addEventListener('click',()=>{if(!deck)return;order=deck.cards.map((_,i)=>i).filter(i=>!known(i));position=0;revealed=false;reviewOnly=true;renderFlashcard();});
  $('fc-reset').addEventListener('click',()=>{if(!deck)return;for(let i=0;i<deck.cards.length;i++)ratings.delete(ratingKey(i));resetOrder();});

  login.addEventListener('submit', async event => {
    event.preventDefault();
    if (unlock.disabled) return;
    if (!globalThis.crypto?.subtle) { $('login-status').textContent = 'Open this site using HTTPS or localhost.'; return; }
    unlock.disabled = true;
    $('login-status').textContent = 'Unlocking…';
    const current = ++generation;
    let pw = password.value; password.value = '';
    try {
      const envelope = await get('library.json', 'json');
      if (envelope.version !== 1 || envelope.iterations !== 600000 || from64(envelope.salt).length !== 16) throw new Error('Invalid library');
      const candidate = await derive(pw, envelope); pw = '';
      let decoded;
      try { decoded = await decrypt(candidate, from64(envelope.manifest), 'manifest'); }
      catch (e) {
        if (current === generation) $('login-status').textContent = 'Incorrect password or damaged library.';
        return;
      }
      const entries = JSON.parse(decoder.decode(decoded));
      new Uint8Array(decoded).fill(0);
      if (!Array.isArray(entries)) throw new Error('Invalid catalog');
      if (current !== generation) return;
      catalog = entries; key = candidate; render();
      $('locked').hidden = true; $('library').hidden = false;
      $('login-status').textContent = ''; $('lock').focus();
      void loadFlashcards(candidate, current);
    } catch (e) {
      if (current === generation) $('login-status').textContent = 'Could not load the library. Reload the page and try again.';
    } finally { pw = ''; if (current === generation) unlock.disabled = false; }
  });
  $('lock').addEventListener('click', lock);
  $('search').addEventListener('input', render);
  $('close').addEventListener('click', () => viewer.close());
  viewer.addEventListener('close', () => { if (!viewer.open) clearPreview(); });
  window.addEventListener('pagehide', lock);
})();

// Public examination timetable; independent of the encrypted reading library.
(() => {
  const rows = [...document.querySelectorAll('.exam-table tbody tr')];
  if (!rows.length) return;
  const zone = new Intl.DateTimeFormat('en-CA', {timeZone:'Europe/Vilnius', year:'numeric', month:'2-digit', day:'2-digit'});
  const calendarDay = instant => {
    const parts = Object.fromEntries(zone.formatToParts(instant).map(p => [p.type, p.value]));
    return Date.UTC(+parts.year, +parts.month - 1, +parts.day) / 86400000;
  };
  function updateSchedule() {
    const now = new Date();
    const today = calendarDay(now);
    let next = null;
    for (const row of rows) {
      const target = new Date(row.querySelector('time').dateTime);
      const remaining = target - now;
      const days = row.querySelector('.exam-days');
      const exact = row.querySelector('.exam-exact');
      row.classList.toggle('exam-past', remaining <= 0);
      row.classList.remove('exam-next');
      if (remaining <= 0) {
        days.textContent = 'Prasidėjo';
        exact.textContent = 'Pradžios laikas praėjo';
        continue;
      }
      if (!next || target < next.target) next = {row, target};
      days.textContent = String(calendarDay(target) - today);
      const minutes = Math.floor(remaining / 60000);
      exact.textContent = minutes === 0 ? '< 1 min.' : `${Math.floor(minutes / 1440)} d. ${Math.floor(minutes % 1440 / 60)} val. ${minutes % 60} min.`;
    }
    if (next) next.row.classList.add('exam-next');
  }
  updateSchedule();
  setInterval(updateSchedule, 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) updateSchedule(); });
})();
