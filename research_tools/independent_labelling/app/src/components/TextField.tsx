import { useRef } from 'react';

interface Props {
  id: string;
  label: string;
  hint?: string;
  value: string;
  maxLength: number;
  minLength?: number;
  multiline?: boolean;
  invalid?: boolean;
  disabled?: boolean;
  /** countEdit is true for the first keystroke of a focus burst only. */
  onChange: (value: string, countEdit: boolean) => void;
}

/**
 * Controlled text input. Every keystroke is dispatched immediately, and the
 * session store persists synchronously, so the last keystroke is saved before
 * the browser can close. A burst of typing in one field counts as one edit.
 * Text is stored exactly as typed.
 */
export function TextField({ id, label, hint, value, maxLength, minLength, multiline, invalid, disabled, onChange }: Props) {
  const inBurst = useRef(false);
  const hintId = hint ? `${id}-hint` : undefined;
  const countId = `${id}-count`;
  const n = value.trim().length;
  const common = {
    id,
    value,
    maxLength,
    disabled,
    'aria-describedby': [hintId, countId].filter(Boolean).join(' '),
    'aria-invalid': invalid || undefined,
    onFocus: () => (inBurst.current = false),
    onBlur: () => (inBurst.current = false),
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
      onChange(e.target.value, !inBurst.current);
      inBurst.current = true;
    },
  };
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {hint && (
        <p className="hint" id={hintId}>
          {hint}
        </p>
      )}
      {multiline ? <textarea {...common} rows={4} /> : <input type="text" {...common} />}
      <p className="count" id={countId}>
        {minLength && n < minLength ? `${n} of at least ${minLength} characters` : `${value.length} / ${maxLength}`}
      </p>
    </div>
  );
}
