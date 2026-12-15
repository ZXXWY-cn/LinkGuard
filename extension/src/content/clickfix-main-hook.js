(() => {
  if (window.__linkGuardMainHooked) return;
  window.__linkGuardMainHooked = true;

  const CLICKFIX_PATTERNS = [
    /\bpowershell(?:\.exe)?\b/i,
    /\bpwsh(?:\.exe)?\b/i,
    /\bmshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)/i,
    /\bcmd(?:\.exe)?\s+\/c\b/i,
    /\bcertutil(?:\.exe)?\s+.*-urlcache/i,
    /\bcurl\s+[^|\n]*\|\s*(?:ba)?sh\b/i,
    /\bwget\s+[^|\n]*\|\s*(?:ba)?sh\b/i,
    /\bregsvr32(?:\.exe)?\s+\/s\b/i,
    /\brundll32(?:\.exe)?\b/i,
    /-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}/i,
  ];

  const clip = navigator.clipboard;
  if (!clip || typeof clip.writeText !== 'function') return;

  const origWriteText = clip.writeText.bind(clip);

  try {
    clip.writeText = function patchedWriteText(text) {
      if (typeof text === 'string' && text.length >= 6) {
        const isMalicious = CLICKFIX_PATTERNS.some((re) => re.test(text));
        if (isMalicious) {
          const snippet = text.trim().slice(0, 200);
          try {
            window.dispatchEvent(
              new CustomEvent('linkguard:clickfix-blocked', {
                detail: { snippet },
              })
            );
          } catch {
            // Ignore event dispatch errors
          }
          return Promise.reject(
            new DOMException('Blocked suspicious clipboard command by LinkGuard', 'NotAllowedError')
          );
        }
      }
      return origWriteText(text);
    };
  } catch {
    // Ignore if clipboard.writeText is non-writable in strict contexts
  }
})();
