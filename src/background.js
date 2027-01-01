/**
 * Relintio Guard — Manifest V3 badge controller.
 *
 * Receives local-only severity summaries from `content-watch.js` (on page load)
 * and `popup.js` (after a deep bundle scan), then renders a crisp toolbar icon
 * badge on that specific tab so users notice leaks, skimmers, or insecure auth
 * cookies immediately without clicking first.
 */

const BADGE_COLORS = {
  critical: { bg: '#ef4444', text: '#ffffff' },
  warning: { bg: '#eab308', text: '#09090b' },
};

function applyTabBadge(tabId, { criticalCount = 0, warningCount = 0 } = {}) {
  if (typeof tabId !== 'number' || tabId < 0) return;

  if (criticalCount > 0) {
    const label = criticalCount > 9 ? '9+' : String(criticalCount);
    chrome.action.setBadgeText({ tabId, text: label });
    chrome.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLORS.critical.bg });
    if (chrome.action.setBadgeTextColor) {
      chrome.action.setBadgeTextColor({ tabId, color: BADGE_COLORS.critical.text });
    }
    chrome.action.setTitle({
      tabId,
      title: `Relintio Guard — ${criticalCount} critical exposure${criticalCount === 1 ? '' : 's'} detected. Click to inspect.`,
    });
    return;
  }

  if (warningCount > 0) {
    chrome.action.setBadgeText({ tabId, text: '!' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLORS.warning.bg });
    if (chrome.action.setBadgeTextColor) {
      chrome.action.setBadgeTextColor({ tabId, color: BADGE_COLORS.warning.text });
    }
    chrome.action.setTitle({
      tabId,
      title: `Relintio Guard — ${warningCount} security warning${warningCount === 1 ? '' : 's'} detected. Click to inspect.`,
    });
    return;
  }

  chrome.action.setBadgeText({ tabId, text: '' });
  chrome.action.setTitle({ tabId, title: 'Inspect Relintio protection' });
}

chrome.runtime.onMessage.addListener((message, sender) => {
  if (!message || message.type !== 'relintio:tab_signal') return;
  const tabId = typeof message.tabId === 'number' ? message.tabId : sender?.tab?.id;
  applyTabBadge(tabId, {
    criticalCount: Number(message.criticalCount || 0),
    warningCount: Number(message.warningCount || 0),
  });
});

// Clear stale badges immediately when a tab starts navigating to a new page.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    applyTabBadge(tabId, { criticalCount: 0, warningCount: 0 });
  }
});
