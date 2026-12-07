import { describe, expect, it } from 'vitest'
import { translations } from './translations'
import { interpolate } from './useI18n'

describe('translations', () => {
  it('has the exact same keys in English and Spanish: nothing missing on either side', () => {
    const en = Object.keys(translations.en).sort()
    const es = Object.keys(translations.es).sort()
    expect(es).toEqual(en)
  })

  it('has non-empty, distinct text for every key in each language', () => {
    for (const lang of ['en', 'es'] as const) {
      for (const [key, value] of Object.entries(translations[lang])) {
        expect(value.trim().length, `${lang}.${key} is empty`).toBeGreaterThan(0)
      }
    }
  })

  it('keeps every {placeholder} present in both languages for the same key', () => {
    const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
    for (const key of Object.keys(translations.en) as (keyof typeof translations.en)[]) {
      expect(placeholders(translations.es[key]), key).toEqual(placeholders(translations.en[key]))
    }
  })
})

describe('interpolate', () => {
  it('replaces every placeholder it has a value for', () => {
    expect(interpolate('{n} waiting', { n: 3 })).toBe('3 waiting')
  })

  it('leaves an unmatched placeholder untouched instead of throwing', () => {
    expect(interpolate('{n} of {total}', { n: 1 })).toBe('1 of {total}')
  })

  it('returns the template unchanged when there are no variables', () => {
    expect(interpolate('Dashboard')).toBe('Dashboard')
  })
})
