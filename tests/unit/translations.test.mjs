import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const adminSrc = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../admin/src');
const translationsDir = path.join(adminSrc, 'translations');

// Keys that so far only have English text, which other locales show until they are translated.
// Remove a key from this list once every locale has it.
const UNTRANSLATED = [];

const readLocale = (file) => JSON.parse(fs.readFileSync(path.join(translationsDir, file), 'utf8'));
const placeholders = (message) => (message.match(/\{\w+\}/g) ?? []).sort();

const english = readLocale('en.json');
const otherLocales = fs.readdirSync(translationsDir).filter((file) => file !== 'en.json');

describe('Translations', () => {
  it('has English text for every key the admin panel uses', () => {
    const used = fs
      .readdirSync(adminSrc, { recursive: true })
      .filter((file) => /\.tsx?$/.test(file))
      .flatMap((file) => {
        const source = fs.readFileSync(path.join(adminSrc, file), 'utf8');
        return [...source.matchAll(/getTranslation\(\s*'([^']+)'\s*\)/g)].map(([, key]) => key);
      });

    assert.ok(used.length > 0, 'Expected to find translation keys in the source');
    assert.deepEqual(
      [...new Set(used)].filter((key) => !(key in english)),
      []
    );
  });

  it("looks up the plugin's own keys with getTranslation", () => {
    const bare = fs
      .readdirSync(adminSrc, { recursive: true })
      .filter((file) => /\.tsx?$/.test(file))
      .flatMap((file) => {
        const source = fs.readFileSync(path.join(adminSrc, file), 'utf8');
        return [...source.matchAll(/\bid:\s*'([^']+)'/g)].map(([, key]) => key);
      });

    // Without the plugin's prefix, Strapi finds no translation and always shows the English text
    assert.deepEqual(
      bare.filter((key) => key in english),
      []
    );
  });

  for (const file of otherLocales) {
    it(`has the same keys and placeholders in ${file} as in en.json`, () => {
      const locale = readLocale(file);
      const missing = Object.keys(english).filter(
        (key) => !locale[key]?.trim() && !UNTRANSLATED.includes(key)
      );
      const unknown = Object.keys(locale).filter((key) => !(key in english));

      assert.deepEqual({ missing, unknown }, { missing: [], unknown: [] });
      for (const [key, message] of Object.entries(locale)) {
        assert.deepEqual(placeholders(message), placeholders(english[key]), key);
      }
    });
  }
});
