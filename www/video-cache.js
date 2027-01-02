/* App-private IndexedDB video storage. No exports or system share sheet. */
window.VideoCache = (() => {
  let database;
  const pending = new Map();
  const controllers = new Map();
  const generations = new Map();
  function db() {
    if (!database) database = new Promise((resolve, reject) => {
      const r = indexedDB.open('diplus-videos-v1', 2);
      r.onupgradeneeded = () => {
        if (!r.result.objectStoreNames.contains('videos')) r.result.createObjectStore('videos', { keyPath: 'id' });
        if (!r.result.objectStoreNames.contains('partials')) r.result.createObjectStore('partials', { keyPath: 'id' });
      };
      r.onblocked = () => { database = null; reject(new Error('请关闭其他调试页面后刷新，以升级下载存储')); };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => { database = null; reject(r.error); };
    });
    return database;
  }
  async function operation(mode, action, storeName = 'videos') {
    const d = await db();
    return new Promise((resolve, reject) => {
      const tx = d.transaction(storeName, mode);
      const r = action(tx.objectStore(storeName));
      tx.oncomplete = () => resolve(r.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('本机存储失败'));
    });
  }
  const id = (scope, key, quality) => JSON.stringify([scope, key, quality]);
  async function playableBlob(blob) {
    if (!(blob instanceof Blob) || blob.size < 12) throw new Error('缓存视频为空或不完整，请重新缓存');
    const head = new Uint8Array(await blob.slice(0, 12).arrayBuffer());
    const box = String.fromCharCode(...head.slice(4, 8));
    if (!['ftyp', 'moov', 'mdat', 'free', 'wide', 'skip'].includes(box)) throw new Error('返回内容不是可识别的 MP4，未保存');
    // 上游可能使用 application/octet-stream；Blob 播放必须指定视频类型。
    return blob.type === 'video/mp4' ? blob : new Blob([blob], {type:'video/mp4'});
  }
  async function remove(scope, key, quality) {
    return operation('readwrite', s => s.delete(id(scope,key,quality)));
  }
  async function get(scope, key, quality) {
    const row = await operation('readonly', s => s.get(id(scope,key,quality)));
    if (!row) return;
    try { row.blob = await playableBlob(row.blob); return row; }
    catch (e) { await remove(scope,key,quality); throw e; }
  }
  async function list(scope) {
    const d = await db();
    return new Promise((resolve, reject) => {
      const tx = d.transaction('videos', 'readonly');
      const rows = [];
      const request = tx.objectStore('videos').openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        const {blob, ...meta} = cursor.value;
        if (meta.scope === scope) rows.push(meta);
        cursor.continue();
      };
      tx.oncomplete = () => resolve(rows);
      tx.onerror = () => reject(tx.error);
    });
  }
  async function save(scope, item, quality, url) {
    const key = item.key || item.videoKey;
    const identity = id(scope,key,quality);
    if (pending.has(identity)) return pending.get(identity);
    const generation = generations.get(scope) || 0;
    const promise = (async () => {
      if (await get(scope,key,quality)) return;
      if ((generations.get(scope) || 0) !== generation) throw new Error('缓存任务已取消');
      const ctrl = new AbortController();
      controllers.set(identity, {scope, ctrl});
      const timer = setTimeout(() => ctrl.abort(), 15 * 60 * 1000);
      try {
        const checkpoint = await operation('readonly', s => s.get(identity), 'partials');
        const parts = checkpoint?.parts || [];
        const blockSize = 1024 * 1024;
        let start = parts.reduce((n, part) => n + part.size, 0), total = checkpoint?.total ?? null;
        while (total === null || start < total) {
          let part, failure;
          for (let attempt = 0; attempt < 15; attempt++) {
            try {
              if (attempt > 0) await new Promise((resolve, reject) => {
                if (ctrl.signal.aborted) { reject(new Error('缓存任务已取消')); return; }
                const cancel = () => { clearTimeout(wait); reject(new Error('缓存任务已取消')); };
                const wait = setTimeout(() => { ctrl.signal.removeEventListener('abort', cancel); resolve(); }, attempt % 5 === 0 ? 15000 : Math.min(8000, 1000 * 2 ** (attempt % 5 - 1)));
                ctrl.signal.addEventListener('abort', cancel, {once:true});
              });
              const end = total === null ? blockSize - 1 : Math.min(total - 1, start + blockSize - 1);
              const response = await fetch(url, {signal:ctrl.signal, cache:'no-store', headers:{Range:`bytes=${start}-${end}`}});
              if (![200,206].includes(response.status)) {
                const detail = (await response.text()).replace(/auth=[^\s&<]+/gi, 'auth=[已隐藏]').slice(0, 180);
                throw new Error(`第 ${Math.floor(start / blockSize) + 1} 块 HTTP ${response.status}${detail ? ' · ' + detail : ''}`);
              }
              if (response.status === 200) {
                if (start !== 0) throw new Error('服务器未遵守视频范围请求');
                part = await response.blob();
                const expected = Number(response.headers.get('Content-Length'));
                if (expected > 0 && expected !== part.size) throw new Error('视频长度不符');
                total = part.size;
              } else {
                const range = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(response.headers.get('Content-Range') || '');
                if (!range || Number(range[1]) !== start || Number(range[3]) <= start) throw new Error('视频范围响应异常');
                const size = Number(range[3]);
                if (total !== null && total !== size) throw new Error('视频文件在读取时发生变化');
                if (Number(range[2]) !== Math.min(end,size-1)) throw new Error('视频分块范围不符');
                part = await response.blob();
                if (part.size !== Number(range[2]) - start + 1) throw new Error('视频分块不完整');
                total = size;
              }
              if (!part.size || /json|text|html/i.test(part.type)) throw new Error('未返回有效视频');
              failure = null; break;
            } catch (e) {
              failure = e;
              if (ctrl.signal.aborted) throw e;
            }
          }
          if (failure) throw new Error(`${failure.message || failure}；已保存 ${(start / 1048576).toFixed(1)} MB，再次下载将继续`);
          if ((generations.get(scope) || 0) !== generation) throw new Error('下载任务已取消');
          parts.push(part); start += part.size;
          await operation('readwrite', s => s.put({id:identity, scope, parts, total, at:Date.now()}), 'partials');
        }
        const blob = await playableBlob(new Blob(parts, {type:'video/mp4'}));
        if ((generations.get(scope) || 0) !== generation) throw new Error('缓存任务已取消');
        await operation('readwrite', s => s.put({id:identity, scope, key, quality, item, blob, bytes:blob.size, at:Date.now()}));
        await operation('readwrite', s => s.delete(identity), 'partials');
      } finally { clearTimeout(timer); controllers.delete(identity); }
    })();
    pending.set(identity,promise);
    try { await promise; } finally { pending.delete(identity); }
  }
  async function clear(scope) {
    generations.set(scope, (generations.get(scope) || 0) + 1);
    for (const {scope: s, ctrl} of controllers.values()) if (s === scope) ctrl.abort();
    await Promise.allSettled([...pending.entries()].filter(([key]) => JSON.parse(key)[0] === scope).map(([,task]) => task));
    for (const row of await list(scope)) await operation('readwrite', s => s.delete(row.id));
    const partials = await operation('readonly', s => s.getAll(), 'partials');
    for (const row of partials) if (row.scope === scope) await operation('readwrite', s => s.delete(row.id), 'partials');
  }
  return {get,list,save,clear};
})();
