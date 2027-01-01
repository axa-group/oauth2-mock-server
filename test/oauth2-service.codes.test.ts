import { describe, it, expect } from 'vitest';

import { IssuedCodes } from '../src/lib/oauth2-service.codes';

describe('IssuedCodes', () => {
  it('should find what was remembered about an issued code', () => {
    const codes = new IssuedCodes();
    const issuedCode = { nonce: 'my-nonce' };

    const code = codes.issue(issuedCode);

    expect(codes.find(code)).toBe(issuedCode);
  });

  it('should issue a different code each time', () => {
    const codes = new IssuedCodes();

    expect(codes.issue({ nonce: undefined })).not.toBe(codes.issue({ nonce: undefined }));
  });

  it('should not find a code which was not issued', () => {
    expect(new IssuedCodes().find('made-up')).toBeUndefined();
  });

  it('should only forget the oldest codes when there are too many', () => {
    const codes = new IssuedCodes(2);

    const issued = ['first', 'second', 'third', 'fourth'].map((nonce) => codes.issue({ nonce }));

    const remembered = issued.map((code) => codes.find(code)?.nonce);
    expect(remembered).toEqual([undefined, undefined, 'third', 'fourth']);
  });

  it('should remember 10,000 codes by default', () => {
    const codes = new IssuedCodes();
    const oldest = codes.issue({ nonce: 'oldest' });
    for (let count = 1; count < 10_000; count++) {
      codes.issue({ nonce: undefined });
    }

    expect(codes.find(oldest)).toBeDefined();
    codes.issue({ nonce: undefined });
    expect(codes.find(oldest)).toBeUndefined();
  });
});
