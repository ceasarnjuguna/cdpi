import { useEffect, useRef, useState } from 'react';
import ESSENTIALS from '../../ESSENTIALS.md?raw';
import GUIDE from '../../REVIEWER_GUIDE.md?raw';
import RUBRIC from '../../RUBRIC-v1.0.md?raw';
import { Markdown } from '../lib/markdown';
import { Icon } from './Icon';

export { ESSENTIALS, GUIDE, RUBRIC };

export type DocTab = 'essentials' | 'guide' | 'rubric';
const LABELS: Record<DocTab, string> = { essentials: 'Essentials', guide: 'Full reviewer guide', rubric: 'Rubric v1.0' };
const SOURCES: Record<DocTab, string> = { essentials: ESSENTIALS, guide: GUIDE, rubric: RUBRIC };

export function DocTabs({ initial = 'essentials' }: { initial?: DocTab }) {
  const [tab, setTab] = useState<DocTab>(initial);
  return (
    <div className="doc">
      <div className="seg" role="group" aria-label="Reference document">
        {(Object.keys(LABELS) as DocTab[]).map((t) => (
          <button key={t} type="button" aria-pressed={tab === t} onClick={() => setTab(t)}>
            {LABELS[t]}
          </button>
        ))}
      </div>
      <article className="prose">
        <Markdown source={SOURCES[tab]} headingOffset={1} />
      </article>
    </div>
  );
}

/** Reference drawer, available from every screen (native modal dialog, Esc closes). */
export function DocDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      if (typeof d.showModal === 'function') d.showModal();
      else d.setAttribute('open', '');
    } else if (!open && d.open) {
      if (typeof d.close === 'function') d.close();
      else d.removeAttribute('open');
    }
  }, [open]);
  return (
    <dialog ref={ref} className="drawer" aria-label="Reference: essentials, guide and rubric" onClose={onClose} onCancel={onClose}>
      <div className="drawer-bar">
        <h2>
          <Icon name="book" /> Reference
        </h2>
        <button type="button" className="ghost" onClick={onClose}>
          <Icon name="x" /> Close
        </button>
      </div>
      {open && <DocTabs initial="essentials" />}
    </dialog>
  );
}
