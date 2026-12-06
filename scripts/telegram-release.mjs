import {isDeepStrictEqual} from 'node:util';

export function requiresTelegram(version) {
  const [major, minor, patch] = version.split('.').map(BigInt);
  return major > 0n || minor > 1n || (minor === 1n && patch >= 8n);
}

export function verifyTelegramModules(modules, qualified) {
  if (!modules.some(({path}) => path === 'modernc.org/sqlite') ||
      modules.some(module => !qualified?.some(candidate => isDeepStrictEqual(candidate, module)))) {
    throw Error('Telegram binary links modules outside the qualified runtime notices');
  }
}
