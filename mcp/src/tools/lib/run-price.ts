// What estimate_execution returns to the AI: the fixed price of the run, per engine, and
// nothing else from the platform's answer. Every field is allowlisted, so a field the
// platform adds later never reaches the AI unseen.

export type PriceOption = {
  engine: string | null;
  priceCredits: number | null;
  freeSelfTest?: boolean;
  quoteToken: string | null;
};

export type PriceCheck = { options: PriceOption[]; availableCredits: number | null };

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** The allowlisted price check. freeSelfTest is optional on the platform. */
export function priceCheckForAgent(data: unknown): PriceCheck {
  const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
  const options = Array.isArray(d.options) ? d.options : [];
  const balance = (d.balance && typeof d.balance === 'object' ? d.balance : {}) as Record<string, unknown>;
  return {
    options: options.map((o) => {
      const opt = (o && typeof o === 'object' ? o : {}) as Record<string, unknown>;
      const out: PriceOption = {
        engine: str(opt.engine),
        priceCredits: num(opt.priceCredits),
        quoteToken: str(opt.quoteToken),
      };
      if (typeof opt.freeSelfTest === 'boolean') out.freeSelfTest = opt.freeSelfTest;
      return out;
    }),
    availableCredits: num(balance.available),
  };
}
