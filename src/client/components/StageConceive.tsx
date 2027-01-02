import { motion } from 'motion/react';
import { Sparkles } from 'lucide-react';

interface StageConceiveProps {
  title: string;
  domain: string;
  brief: string;
  requirementsText: string;
  budgetUsd: string;
  principalId: string;
  busy: boolean;
  onTitleChange: (v: string) => void;
  onDomainChange: (v: string) => void;
  onBriefChange: (v: string) => void;
  onRequirementsChange: (v: string) => void;
  onBudgetChange: (v: string) => void;
  onPrincipalChange: (v: string) => void;
  onSubmit: (e: React.FormEvent) => void;
}

export function StageConceive({
  title,
  domain,
  brief,
  requirementsText,
  budgetUsd,
  principalId,
  busy,
  onTitleChange,
  onDomainChange,
  onBriefChange,
  onRequirementsChange,
  onBudgetChange,
  onPrincipalChange,
  onSubmit,
}: StageConceiveProps) {
  return (
    <section className="panel" aria-label="Product conception and Event Storming compiler">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Conceive Product & Compile Execution DAG</h2>
          <p className="panel-desc">
            Compiles business requirements into Bounded Contexts and $0 DIRECT, DELEGATED, or HUMAN_ONLY flows.
          </p>
        </div>
      </div>

      <form onSubmit={onSubmit} className="form-grid">
        <div className="field">
          <label htmlFor="verdis-title">Product / Mission Title</label>
          <input
            id="verdis-title"
            className="input"
            value={title}
            onChange={(e) => onTitleChange(e.target.value)}
            required
          />
        </div>

        <div className="field">
          <label htmlFor="verdis-domain">Domain</label>
          <input
            id="verdis-domain"
            className="input"
            value={domain}
            onChange={(e) => onDomainChange(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor="verdis-budget">FinOps Budget Cap (USD)</label>
          <input
            id="verdis-budget"
            className="input tabular"
            type="number"
            step="0.05"
            min="0"
            value={budgetUsd}
            onChange={(e) => onBudgetChange(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor="verdis-principal">Authority Principal</label>
          <input
            id="verdis-principal"
            className="input mono"
            value={principalId}
            onChange={(e) => onPrincipalChange(e.target.value)}
          />
        </div>

        <div className="field field-full">
          <label htmlFor="verdis-brief">Product Brief</label>
          <textarea
            id="verdis-brief"
            className="textarea"
            value={brief}
            onChange={(e) => onBriefChange(e.target.value)}
            required
          />
        </div>

        <div className="field field-full">
          <label htmlFor="verdis-reqs">Business Requirements (one per line)</label>
          <textarea
            id="verdis-reqs"
            className="textarea"
            value={requirementsText}
            onChange={(e) => onRequirementsChange(e.target.value)}
            required
          />
        </div>

        <div className="field-full btn-row">
          <motion.button
            whileTap={{ scale: 0.97 }}
            type="submit"
            className="btn btn-primary"
            disabled={busy}
          >
            <Sparkles size={16} />
            {busy ? 'Compiling…' : 'Compile spec.dag.v2'}
          </motion.button>
        </div>
      </form>
    </section>
  );
}
