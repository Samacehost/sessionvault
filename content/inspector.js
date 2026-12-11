/**
 * SessionVault Content DOM & Behavioral Inspector (Classic MV3 Isolated-World Script)
 * Inspects DOM authentication indicators, CSRF fields/metas, MFA/CAPTCHA hints,
 * and authenticated UI signals without ever reading credential input values.
 */
(() => {
  'use strict';

  function inspectDomSignals() {
    const csrfMetaNames = [];
    const metas = document.querySelectorAll('meta[name]');
    for (const meta of metas) {
      const name = meta.getAttribute('name') || '';
      if (/csrf|xsrf|anti-?forgery/i.test(name)) {
        csrfMetaNames.push(name);
      }
    }

    const csrfInputNames = [];
    const hiddenInputs = document.querySelectorAll('input[type="hidden"][name]');
    for (const input of hiddenInputs) {
      const name = input.getAttribute('name') || '';
      if (/^(_token|csrf_token|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|xsrf)/i.test(name)) {
        if (!csrfInputNames.includes(name)) {
          csrfInputNames.push(name);
        }
      }
    }

    // Never read `.value` from any password/auth input field
    const passwordInputs = document.querySelectorAll('input[type="password"]');
    const hasPasswordField = passwordInputs.length > 0;

    const formActions = Array.from(document.querySelectorAll('form[action]')).map((f) =>
      (f.getAttribute('action') || '').toLowerCase()
    );
    const hasLoginFormAction = formActions.some((a) => /(login|signin|sign-in|auth|session)/.test(a));

    const interactiveEls = Array.from(document.querySelectorAll('a, button, [role="button"], input[type="submit"]')).slice(0, 250);
    let hasLogoutControl = false;
    let hasOAuthButtons = false;
    let hasLoginCta = false;
    let hasUserIndicator = false;

    for (const el of interactiveEls) {
      const text = (el.textContent || el.getAttribute('value') || el.getAttribute('aria-label') || '').trim().toLowerCase();
      const href = (el.getAttribute('href') || '').toLowerCase();

      if (/(log\s*out|sign\s*out|disconnect)/.test(text) || /\/(logout|signout|sign-out)/.test(href)) {
        hasLogoutControl = true;
      }
      if (/(continue|sign\s*in|log\s*in)\s+with\s+(google|github|microsoft|apple|okta|sso|saml)/i.test(text)) {
        hasOAuthButtons = true;
      }
      if (/^(sign\s*in|log\s*in|login)$/i.test(text) || /\/(login|signin|sign-in)\b/.test(href)) {
        hasLoginCta = true;
      }
      if (/(my\s*account|profile|account\s*settings|billing|workspace|api\s*keys)/i.test(text)) {
        hasUserIndicator = true;
      }
    }

    // Additional structural authenticated UI clues (avatars, user menus)
    if (!hasUserIndicator) {
      const userNodes = document.querySelectorAll('[data-testid*="user" i], [aria-label*="account" i], [aria-label*="profile" i], [class*="avatar" i]');
      if (userNodes.length > 0 && !hasPasswordField) {
        hasUserIndicator = true;
      }
    }

    // Detect MFA / OTP / Captcha / Session-expired cues for honest restoration reporting
    const bodySample = (document.body?.innerText || '').slice(0, 8000).toLowerCase();
    const hasMfaCue = Boolean(
      document.querySelector('input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="mfa" i], input[name*="2fa" i]')
    ) || /(two-factor|2-step verification|verification code|authenticator app|enter the code|security key)/.test(bodySample);

    const hasCaptchaCue = Boolean(
      document.querySelector('.g-recaptcha, .h-captcha, .cf-turnstile, iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"]')
    ) || /(verify you are human|complete the captcha)/.test(bodySample);

    const hasWebAuthnHint = /(passkey|security key|biometric|touch id|face id)/.test(bodySample) ||
      Boolean(document.querySelector('input[autocomplete*="webauthn"]'));

    const hasExpiredTextCue = /(session expired|session has expired|please log in again|please sign in again|timed out|you were signed out)/.test(bodySample);

    return {
      origin: window.location.origin.toLowerCase(),
      pathname: window.location.pathname || '/',
      title: document.title || window.location.hostname,
      hasPasswordField,
      hasLoginFormAction,
      hasLoginCta,
      hasLogoutControl,
      hasUserIndicator,
      hasOAuthButtons,
      hasMfaCue,
      hasCaptchaCue,
      hasWebAuthnHint,
      hasExpiredTextCue,
      csrfMetaNames: Array.from(new Set(csrfMetaNames)),
      csrfInputNames,
      inspectedAt: Date.now(),
    };
  }

  if (!globalThis.__SV_DOM_INSPECTOR_BOUND__) {
    globalThis.__SV_DOM_INSPECTOR_BOUND__ = true;
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (message?.action === 'SV_INSPECT_DOM') {
        sendResponse(inspectDomSignals());
        return true;
      }
      return false;
    });
  }

  return inspectDomSignals();
})();

