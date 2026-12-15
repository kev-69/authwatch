import type { Source } from '../events/schema.ts';
import { createNginxParser } from './nginx.ts';
import { createSshAuthParser, type SshParserOptions } from './ssh-auth.ts';
import type { LineParser } from './types.ts';

export type { LineParser, ParseResult } from './types.ts';

export const SOURCES: readonly Source[] = ['ssh', 'nginx', 'waf'];

export function isSource(value: string): value is Source {
  return (SOURCES as readonly string[]).includes(value);
}

export function createParser(source: Source, options: SshParserOptions = {}): LineParser {
  switch (source) {
    case 'ssh':
      return createSshAuthParser(options);
    case 'nginx':
      return createNginxParser();
    case 'waf':
      // The field mapping depends on which WAF produces the JSON (ModSecurity, Coraza, a cloud WAF and so on).
      throw new Error('WAF parser not implemented yet: fill in src/parsers/waf-json.ts once a sample of the JSON format is available');
  }
}
