// A made-up company's Entra ID sign-in logs, in the shapes the portal, diagnostic settings and Sentinel export: a month of
// ordinary days for about 120 people, and, if asked, one intrusion. Every name and address is invented (addresses are from
// the ranges set aside for documentation). Used by the tests and to see how often the rules are wrong on ordinary traffic.
//   import { entra, toPortal, toDiagnostic, toSentinelCSV } from './synth_entra.mjs'
import { domain } from './synth.mjs';
const DAY = 86400, HOUR = 3600;

export function entra({ seed = 7, people = 120, days = 30, attack = true, end = Date.UTC(2026, 11, 8, 23) / 1000, suffix = 'tallow.example' } = {}) {
  let s = seed * 7919 + 17; const rnd = () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
  const pick = (l) => l[Math.floor(rnd() * l.length)], hex = (n) => Array.from({ length: n }, () => Math.floor(rnd() * 16).toString(16)).join('');
  const guid = () => hex(8) + '-' + hex(4) + '-4' + hex(3) + '-a' + hex(3) + '-' + hex(12), servers = Array.from({ length: 6 }, () => hex(8) + '-' + hex(4) + '-4' + hex(3) + '-a' + hex(3)), request = () => pick(servers) + '-' + hex(10) + '00';
  const T0 = end - days * DAY, rows = [], OFFICE = { ip: '198.51.100.20', asn: 64500, country: 'US', city: 'Columbus' };
  // the same people as the made-up domain, so the two can be opened together
  const seen = new Set(), names = [];
  for (const e of domain({ seed }).events) { const n = (e.f.TargetUserName || '').split('@')[0]; if (e.id === 4768 && !n.endsWith('$') && !/^(svc|adm|krbtgt|kiosk|mfp)/.test(n) && !seen.has(n)) { seen.add(n); names.push(n); } if (names.length >= people) break; }
  const APPS = [['Microsoft Office', 'Microsoft Graph', 'Mobile Apps and Desktop clients'], ['OfficeHome', 'Office 365 Exchange Online', 'Browser'], ['Microsoft Teams', 'Microsoft Teams Services', 'Mobile Apps and Desktop clients'], ['SharePoint Online Web Client Extensibility', 'Office 365 SharePoint Online', 'Browser'], ['Expenses', 'Expenses', 'Browser'], ['Azure Portal', 'Azure Resource Manager', 'Browser']];
  const staff = names.map((n, i) => ({ n, i, id: guid(), home: { ip: '203.0.113.' + (10 + i % 220), asn: 64510 + i % 5, country: 'US', city: pick(['Columbus', 'Dayton', 'Akron']) }, phone: { ip: '192.0.2.' + (10 + i % 200), asn: 64520 + i % 2, country: 'US', city: 'Columbus' }, os: rnd() < 0.85 ? 'Windows10' : 'MacOs', pc: 'WS-' + String(100 + i), remote: rnd() < 0.35, vpn: rnd() < 0.08, mfa: pick(['Mobile app notification', 'Mobile app notification', 'Text message']) }));
  const add = (t, p, from, o) => { rows.push({ t, p, from, corr: guid(), id: request(), code: 0, live: false, app: APPS[0], ...o }); return rows[rows.length - 1]; };
  // one working session: sign in, sometimes by way of MFA, then tokens in the background every hour or so
  function session(p, t, hours, from, os, dev) {
    const sid = guid(), corr = guid(), app = pick(APPS.slice(0, 5)), id = request();
    if (rnd() < 0.05) add(t - 25, p, from, { code: 50126, live: true, app, os, corr: guid() });
    if (rnd() < 0.3) { add(t - 12, p, from, { code: 50074, live: true, app, os, corr, id, mfa: p.mfa, step: 'Authentication in progress' }); if (rnd() < 0.04) add(t - 8, p, from, { code: 500121, live: true, app, os, corr, mfa: p.mfa }); }
    add(t, p, from, { live: true, app, os, corr, sid, dev, mfa: p.mfa });
    if (rnd() < 0.2) add(t + 1, p, from, { live: true, app, os, corr, sid, dev, code: 50140 });
    for (let q = t + 2; q < t + hours * HOUR; q += (0.4 + rnd()) * HOUR) for (const a of APPS.slice(0, 4)) if (rnd() < 0.6) add(q + rnd() * 20, p, p.vpn && rnd() < 0.3 ? OFFICE : from, { app: a, os, sid, dev, token: 'primaryRefreshToken' });
    return sid;
  }
  for (let d = 0; d < days; d++) {
    const day = T0 + d * DAY, wd = new Date(day * 1000).getUTCDay();
    for (const p of staff) {
      if (wd === 0 || wd === 6 ? rnd() > 0.1 : rnd() > 0.92) continue;
      session(p, day + (13 + rnd() * 3) * HOUR, 7 + rnd() * 2, p.remote || rnd() < 0.15 ? p.home : OFFICE, p.os, p.pc);
      if (rnd() < 0.6) session(p, day + (12 + rnd() * 12) * HOUR, 1, p.phone, 'Ios', '');
    }
    // an app that reads mail at night, a developer who uses the command line, a scanner with an old mail protocol
    for (let h = 0; h < 24; h += 2) add(day + h * HOUR + 90, { app: 'payroll-sync', id: 'a1' }, { ip: '198.51.100.40', asn: 64500, country: 'US', city: '' }, { stream: 'ServicePrincipalSignInLogs', app: ['', 'Microsoft Graph', ''] });
    for (let h = 0; h < 24; h += 6) add(day + h * HOUR + 30, { app: 'vm-build', id: 'a2' }, { ip: '', asn: 0, country: '', city: '' }, { stream: 'ManagedIdentitySignInLogs', app: ['', 'Azure Key Vault', ''] });
    if (wd % 6) add(day + 15 * HOUR + rnd() * HOUR, staff[3], OFFICE, { live: true, app: ['Microsoft Azure CLI', 'Azure Resource Manager', 'Mobile Apps and Desktop clients'], protocol: 'deviceCode', os: 'Linux', sid: guid(), mfa: staff[3].mfa });
    add(day + 9 * HOUR, staff[5], OFFICE, { live: true, app: ['Office 365 Exchange Online', 'Office 365 Exchange Online', 'Authenticated SMTP'], os: '' });
  }
  // two people travel, one of them abroad
  session(staff[8], T0 + 20 * DAY + 9 * HOUR, 6, { ip: '192.0.2.240', asn: 64530, country: 'DE', city: 'Hamburg' }, staff[8].os, staff[8].pc);
  session(staff[9], T0 + 21 * DAY + 15 * HOUR, 6, { ip: '192.0.2.241', asn: 64531, country: 'US', city: 'Denver' }, staff[9].os, staff[9].pc);

  const planted = [];
  if (attack) {
    // sprayed from a rented network, one address after another. One password is right, and MFA stops it
    const t = end - 1.4 * DAY, NET = (k) => ({ ip: '198.18.7.' + (20 + k), asn: 64555, country: 'NL', city: 'Amsterdam' }), CLI = ['Azure Active Directory PowerShell', 'Windows Azure Active Directory', 'Mobile Apps and Desktop clients'], victim = staff[30], second = staff[31], third = staff[32];
    staff.slice(20, 60).forEach((p, k) => add(t + k * 7 + rnd() * 4, p, NET(k % 12), { code: p === victim ? 50076 : 50126, live: true, app: CLI, protocol: 'ropc', os: '' })); planted.push(['spray-wide', '*'], ['spray-hit', victim.n], ['password-only', victim.n]);
    // that password, tried on other apps, then prompts until one is approved
    for (const [k, a] of [['Office 365 Exchange Online', 'Browser'], ['Microsoft Azure CLI', 'Mobile Apps and Desktop clients'], ['Microsoft Office', 'Mobile Apps and Desktop clients']].entries()) add(t + 1200 + k * 40, victim, NET(3), { code: 50074, live: true, app: [a[0], 'Microsoft Graph', a[1]], os: 'Linux' }); planted.push(['mfa-probe', victim.n]);
    for (let k = 0; k < 8; k++) add(t + 2000 + k * 45, victim, NET(3), { code: 500121, live: true, app: APPS[1], os: 'Linux', mfa: 'Mobile app notification' });
    add(t + 2420, victim, NET(3), { live: true, app: APPS[1], os: 'Linux', sid: guid(), mfa: 'Mobile app notification' }); planted.push(['mfa-push', victim.n], ['mfa-push-hit', victim.n], ['new-country', victim.n]);
    // a colleague is sent a code to type
    const sid = guid(); add(t + 9000, second, NET(4), { live: true, app: APPS[0], protocol: 'deviceCode', os: '', sid, mfa: second.mfa }); for (let k = 1; k < 6; k++) add(t + 9000 + k * 700, second, NET(4), { app: APPS[0], os: '', sid, token: 'refreshToken' }); planted.push(['device-code', second.n]);
    // and a third one's session is lifted and used elsewhere while they work
    const day = Math.floor(end / DAY) * DAY, mine = session(third, day + 14 * HOUR, 7, third.home, 'Windows10', third.pc); for (let k = 0; k < 6; k++) add(day + 16 * HOUR + k * 400, third, NET(5), { app: APPS[k % 4], os: 'Linux', sid: mine, token: 'none' }); planted.push(['session-moved', third.n]);
  }
  rows.sort((a, b) => a.t - b.t);
  return { rows: rows.map((r) => record(r, suffix)), planted, staff: staff.map((p) => p.n) };
}

const REASON = { 0: 'Other.', 50126: 'Error validating credentials due to invalid username or password.', 50074: 'Strong Authentication is required.', 50076: 'Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication.', 500121: 'Authentication failed during strong authentication request.', 50140: 'This error occurred due to \'Keep me signed in\' interrupt when the user was signing-in.' };
// one record as Graph and the portal's JSON have it
function record(r, suffix) {
  const at = new Date(r.t * 1000).toISOString().replace(/\.(\d{3})Z/, '.$1Z'), app = r.stream !== undefined, browser = r.app[2] === 'Browser' ? 'Chrome 143.0.0' : 'Rich Client 4.90.0.0';
  return { id: r.id, createdDateTime: at, userDisplayName: app ? '' : r.p.n, userPrincipalName: app ? '' : r.p.n + '@' + suffix, userId: app ? '' : r.p.id, appId: '', appDisplayName: r.app[0], ipAddress: r.from.ip, clientAppUsed: r.app[2], userAgent: '', correlationId: r.corr, conditionalAccessStatus: 'notApplied', originalRequestId: r.id, isInteractive: r.live,
    tokenIssuerType: 'AzureAD', riskLevelDuringSignIn: 'hidden', riskState: 'none', resourceDisplayName: r.app[1], servicePrincipalName: app ? r.p.app : null, servicePrincipalId: app ? '11111111-2222-4333-8444-5555555555' + r.p.id : '', signInEventTypes: [app ? (r.stream[0] === 'M' ? 'managedIdentity' : 'servicePrincipal') : r.live ? 'interactiveUser' : 'nonInteractiveUser'],
    autonomousSystemNumber: r.from.asn || null, incomingTokenType: r.token || 'none', authenticationProtocol: r.protocol || 'none', originalTransferMethod: 'none', sessionId: r.sid || '', status: { errorCode: r.code, failureReason: REASON[r.code] || 'Other.', additionalDetails: null },
    deviceDetail: { deviceId: '', displayName: r.dev || '', operatingSystem: r.os || '', browser: r.os ? browser : '', isCompliant: false, isManaged: false, trustType: null }, location: { city: r.from.city, state: '', countryOrRegion: r.from.country, geoCoordinates: { latitude: null, longitude: null } },
    mfaDetail: r.mfa && r.live ? { authMethod: r.mfa } : null, authenticationDetails: r.live ? [{ authenticationStepDateTime: at, authenticationMethod: r.mfa || 'Password', succeeded: r.code === 0, authenticationStepResultDetail: r.code === 500121 ? 'MFA denied; user declined the authentication' : r.step || '' }] : [] };
}
const streamOf = (r) => ({ interactiveUser: 'SignInLogs', nonInteractiveUser: 'NonInteractiveUserSignInLogs', servicePrincipal: 'ServicePrincipalSignInLogs', managedIdentity: 'ManagedIdentitySignInLogs' }[r.signInEventTypes[0]]);
export const toPortal = (rows) => JSON.stringify(rows);
export const toDiagnostic = (rows) => rows.map((r) => { const { signInEventTypes, ...p } = r; return JSON.stringify({ time: r.createdDateTime, resourceId: '/tenants/x/providers/Microsoft.aadiam', operationName: 'Sign-in activity', category: streamOf(r), tenantId: 'x', resultType: String(r.status.errorCode), callerIpAddress: r.ipAddress, properties: p }); }).join('\n');
const cell = (v) => { v = v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
const csv = (cols, rows) => [cols.map(([n]) => cell(n)).join(',')].concat(rows.map((r) => cols.map(([, f]) => cell(f(r))).join(','))).join('\r\n');
export const toSentinelCSV = (rows) => csv([['TimeGenerated [UTC]', (r) => new Date(r.createdDateTime).toLocaleString('en-US', { timeZone: 'UTC' }).replace(/ ([AP]M)/, '.000 $1')], ['CreatedDateTime [UTC]', (r) => r.createdDateTime], ['Category', streamOf], ['ResultType', (r) => r.status.errorCode], ['CorrelationId', (r) => r.correlationId], ['Id', (r) => r.id], ['UserPrincipalName', (r) => r.userPrincipalName], ['UserId', (r) => r.userId], ['ServicePrincipalName', (r) => r.servicePrincipalName],
  ['ServicePrincipalId', (r) => r.servicePrincipalId], ['AppDisplayName', (r) => r.appDisplayName], ['ResourceDisplayName', (r) => r.resourceDisplayName], ['IPAddress', (r) => r.ipAddress], ['ClientAppUsed', (r) => r.clientAppUsed], ['AuthenticationProtocol', (r) => r.authenticationProtocol], ['IncomingTokenType', (r) => r.incomingTokenType], ['SessionId', (r) => r.sessionId], ['AutonomousSystemNumber', (r) => r.autonomousSystemNumber],
  ['DeviceDetail', (r) => r.deviceDetail], ['LocationDetails', (r) => r.location], ['Status', (r) => r.status], ['MfaDetail', (r) => r.mfaDetail], ['AuthenticationDetails', (r) => r.authenticationDetails], ['IsInteractive', (r) => r.isInteractive], ['Type', (r) => 'SigninLogs']], rows);
// the portal's own CSV: one log a file, with its name saying which
export const toPortalCSV = (rows) => csv([['Date (UTC)', (r) => r.createdDateTime], ['Request ID', (r) => r.id], ['User agent', () => ''], ['Correlation ID', (r) => r.correlationId], ['User ID', (r) => r.userId], ['User', (r) => r.userDisplayName], ['Username', (r) => r.userPrincipalName], ['User type', () => 'Member'], ['Incoming token type', (r) => r.incomingTokenType], ['Authentication Protocol', (r) => r.authenticationProtocol], ['Application', (r) => r.appDisplayName], ['Application ID ', () => ''], ['Resource', (r) => r.resourceDisplayName],
  ['IP address', (r) => r.ipAddress], ['Location', (r) => (r.location.countryOrRegion ? r.location.city + ', , ' + r.location.countryOrRegion : '')], ['Status', (r) => (r.status.errorCode === 0 ? 'Success' : r.status.errorCode < 50100 ? 'Interrupted' : 'Failure')], ['Sign-in error code', (r) => r.status.errorCode || ''], ['Failure reason', (r) => r.status.failureReason], ['Client app', (r) => r.clientAppUsed], ['Browser', (r) => r.deviceDetail.browser], ['Operating System', (r) => r.deviceDetail.operatingSystem], ['Session ID', (r) => r.sessionId], ['Autonomous system  number', (r) => r.autonomousSystemNumber]], rows);
