import { describe, expect, it } from 'vitest';
import { createRevTracker, isWrite } from './dataRev';

describe('createRevTracker', () => {
  it('takes the first answer as the mark', () => {
    const t = createRevTracker();
    expect(t.observe('run1.5', false)).toBe(false);
    expect(t.observe('run1.5', false)).toBe(false);
  });

  it('reports a change it did not make', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    expect(t.observe('run1.6', false)).toBe(true);
    // Seen once, not again.
    expect(t.observe('run1.6', false)).toBe(false);
  });

  it('keeps quiet about its own write', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    expect(t.observe('run1.6', true)).toBe(false);
    expect(t.observe('run1.6', false)).toBe(false);
  });

  it('reports its own write that landed on top of someone else’s', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    expect(t.observe('run1.7', true)).toBe(true);
  });

  it('ignores an answer overtaken on the way back', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    t.observe('run1.7', false);
    expect(t.observe('run1.6', false)).toBe(false);
    expect(t.observe('run1.8', true)).toBe(false);
  });

  it('reports a restarted panel even with a lower count', () => {
    const t = createRevTracker();
    t.observe('run1.40', false);
    expect(t.observe('run2.0', false)).toBe(true);
    expect(t.observe('run2.1', true)).toBe(false);
  });

  it('ignores answers without a count', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    for (const raw of [undefined, null, '', 'garbage', '.5', 'run1.', 'run1.-1', 'run1.x', 42]) {
      expect(t.observe(raw, false)).toBe(false);
    }
    expect(t.observe('run1.6', false)).toBe(true);
  });

  it('starts over after a reset', () => {
    const t = createRevTracker();
    t.observe('run1.5', false);
    t.reset();
    expect(t.observe('run1.9', false)).toBe(false);
    expect(t.observe('run1.10', false)).toBe(true);
  });
});

describe('isWrite', () => {
  it('matches the methods the panel counts', () => {
    expect(isWrite(undefined)).toBe(false);
    expect(isWrite('get')).toBe(false);
    expect(isWrite('HEAD')).toBe(false);
    expect(isWrite('options')).toBe(false);
    expect(isWrite('post')).toBe(true);
    expect(isWrite('PATCH')).toBe(true);
    expect(isWrite('put')).toBe(true);
    expect(isWrite('delete')).toBe(true);
  });
});
