// The closing summary of verify_keys.
//
// Kept apart from the verb so the wording can be tested without a platform. Each key
// carries where it was checked: at a file the caller named in `files`, or at the
// scripts' default name inside `dir`. Only a key fetched at a default name can mean
// the caller's real file, under another name, was never looked at.

export type VerifyResult = {
  key: string;
  status: string;
  /** 'given' = the file the caller named in `files`; 'default' = the scripts' name in `dir`. */
  checkedAt: 'given' | 'default';
  note?: string;
};

export function verifySummary(results: VerifyResult[]): string {
  const bad = results.filter(r => ['stale', 'missing', 'download-mismatch'].includes(r.status));
  if (bad.length > 0) {
    return `${bad.length} key(s) need attention. TELL THE USER which ones and what the note says.`;
  }

  const fetched = results.filter(r => r.status === 'downloaded' || r.status === 'replaced');
  if (fetched.length === 0) {
    return 'Every public key on this machine matches the platform.';
  }

  // "Matches" only when nothing had to be fetched: a key fetched at a default name may
  // not be the file the caller actually uses.
  let summary = `${fetched.length} key(s) were missing or out of date and have been fetched from the platform (see results); `
    + 'those files now match.';
  const atDefault = fetched.filter(r => r.checkedAt === 'default').map(r => r.key);
  if (atDefault.length === 1) {
    summary += ` ${atDefault[0]} was checked at its default file name. If you keep that key under another name, `
      + 'call verify_keys again with it in `files`: that file was not checked.';
  } else if (atDefault.length > 1) {
    summary += ` ${atDefault.join(', ')} were checked at their default file names. If you keep those keys under other names, `
      + 'call verify_keys again with them in `files`: those files were not checked.';
  }
  return summary;
}
