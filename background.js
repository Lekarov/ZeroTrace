// Whitelist protects cookies, localStorage and indexedDB. Everything else (history,
// downloads, cache, forms/passwords) is wiped for all sites regardless of whitelist.

importScripts('cookie-utils.js');

async function safeRemove(options, dataType) {
  try { await chrome.browsingData.remove(options, dataType); } catch {}
}

async function cleanCookies(whitelist) {
  await cleanCookiesKeeping(cookie => isWhitelisted(cookie.domain, whitelist));
}

async function performClean(whitelist, categories) {
  // Migration: old 'storage' key → localStorage + indexedDB
  if (categories.includes('storage')) {
    categories = [...categories.filter(c => c !== 'storage'), 'localStorage', 'indexedDB'];
  }
  // Migration: old 'history' silently included downloads
  if (categories.includes('history') && !categories.includes('downloads')) {
    categories = [...categories, 'downloads'];
  }

  const tasks = [];

  // Resolved before history is wiped below, so subdomain discovery still sees it.
  const needsExcluded = categories.includes('localStorage') || categories.includes('indexedDB');
  const excludedOrigins = needsExcluded ? await getWhitelistedOrigins(whitelist) : [];

  if (categories.includes('history')) {
    tasks.push(chrome.history.deleteAll().catch(() => {}));
  }
  if (categories.includes('downloads')) {
    tasks.push(safeRemove({ since: 0 }, { downloads: true }));
  }
  if (categories.includes('cache')) {
    tasks.push(safeRemove({ since: 0 }, { cache: true }));
    tasks.push(safeRemove({ since: 0 }, { cacheStorage: true }));
    tasks.push(safeRemove({ since: 0 }, { serviceWorkers: true }));
  }
  if (categories.includes('cookies')) {
    tasks.push(cleanCookies(whitelist));
  }
  if (categories.includes('localStorage')) {
    const opts = { since: 0 };
    if (excludedOrigins.length) opts.excludedOrigins = excludedOrigins;
    tasks.push(safeRemove(opts, { localStorage: true }));
  }
  if (categories.includes('indexedDB')) {
    const opts = { since: 0 };
    if (excludedOrigins.length) opts.excludedOrigins = excludedOrigins;
    tasks.push(safeRemove(opts, { indexedDB: true }));
  }
  if (categories.includes('forms')) {
    tasks.push(safeRemove({ since: 0 }, { formData: true }));
    tasks.push(safeRemove({ since: 0 }, { passwords: true }));
  }

  await Promise.allSettled(tasks);
}

chrome.runtime.onStartup.addListener(async () => {
  const data = await chrome.storage.sync.get(['autoCleanOnStartup', 'whitelist', 'selectedCategories']);
  if (!data.autoCleanOnStartup) return;
  await performClean(
    data.whitelist || [],
    data.selectedCategories || ['history', 'downloads', 'cache', 'cookies', 'localStorage', 'indexedDB']
  );
});
