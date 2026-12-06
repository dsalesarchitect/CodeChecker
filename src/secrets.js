// Leaked-secret detection. Values are masked before they reach the report.
export const SECRET_RULES = [
  { id: 'aws-access-key', title: 'AWS access key ID', severity: 'high', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/ },
  { id: 'aws-secret', title: 'AWS secret access key', severity: 'critical', re: /aws_?secret_?access_?key["'\s:=]{1,6}([A-Za-z0-9/+=]{40})\b/i },
  { id: 'github-pat', title: 'GitHub personal access token', severity: 'critical', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{60,255}\b/ },
  { id: 'gitlab-pat', title: 'GitLab token', severity: 'critical', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/ },
  { id: 'slack-token', title: 'Slack token', severity: 'high', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'slack-webhook', title: 'Slack webhook', severity: 'medium', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/ },
  { id: 'stripe-live', title: 'Stripe live secret key', severity: 'critical', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
  { id: 'google-api', title: 'Google API key', severity: 'medium', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'gcp-sa', title: 'Google Cloud service-account key', severity: 'critical', re: /"type"\s*:\s*"service_account"[\s\S]{0,400}"private_key"/ },
  { id: 'private-key', title: 'Private key block', severity: 'critical', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/ },
  { id: 'openai-key', title: 'OpenAI API key', severity: 'critical', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/ },
  { id: 'anthropic-key', title: 'Anthropic API key', severity: 'critical', re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/ },
  { id: 'hf-token', title: 'Hugging Face token', severity: 'high', re: /\bhf_[A-Za-z0-9]{34,}\b/ },
  { id: 'npm-token', title: 'npm access token', severity: 'critical', re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: 'pypi-token', title: 'PyPI API token', severity: 'critical', re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/ },
  { id: 'discord-bot', title: 'Discord bot token', severity: 'high', re: /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b/ },
  { id: 'telegram-token', title: 'Telegram bot token', severity: 'high', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/ },
  { id: 'twilio', title: 'Twilio API key', severity: 'high', re: /\bSK[0-9a-fA-F]{32}\b/ },
  { id: 'sendgrid', title: 'SendGrid API key', severity: 'high', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/ },
  { id: 'azure-storage', title: 'Azure storage account key', severity: 'critical', re: /AccountKey=[A-Za-z0-9+/=]{80,90}/ },
  { id: 'azure-sas', title: 'Azure SAS token', severity: 'medium', re: /[?&]sig=[A-Za-z0-9%+/=]{40,}&?/ },
  { id: 'db-url-password', title: 'Database URL with password', severity: 'high', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/"']{1,64}:([^\s@/"']{4,128})@[^\s"']+/ },
  { id: 'jwt', title: 'JSON Web Token', severity: 'low', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: 'generic-password', title: 'Hardcoded password', severity: 'low', re: /\b(?:password|passwd|pwd|secret|api_?key|access_?token)\b["']?\s*[:=]\s*["']([^"'\s$<>{}]{8,64})["']/i },
];

const PLACEHOLDER = /^(?:x+|\*+|0+|your|example|changeme|password|secret|test|dummy|sample|placeholder|<|\$\{|%|\{\{)/i;

export function mask(value) {
  if (!value) return '';
  if (value.length <= 8) return value[0] + '•'.repeat(value.length - 1);
  return value.slice(0, 4) + '•'.repeat(Math.min(16, value.length - 8)) + value.slice(-4);
}

export function isLikelyPlaceholder(value) {
  return PLACEHOLDER.test(value) || /^(.)\1+$/.test(value) || /example|sample|dummy|xxxx|abcdef|123456/i.test(value);
}

/** Lower severity for secrets in test/example/docs paths. */
export function contextSeverity(severity, relPath) {
  if (/(?:^|[\\/])(?:test|tests|__tests__|spec|fixtures?|examples?|samples?|mocks?|docs?|testdata)(?:[\\/]|$)|\.(?:md|txt|rst)$|\.example$|\.sample$|\.template$/i.test(relPath)) {
    return { critical: 'medium', high: 'low', medium: 'low', low: 'info', info: 'info' }[severity];
  }
  return severity;
}
