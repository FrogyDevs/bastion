import { useState } from 'react'

import { useFeedback } from '../api/hooks'
import { PLAYBOOKS, type Incident, type Severity, type Verdict } from '../api/types'
import { formatTime, label } from '../format'
import { useI18n } from '../i18n/messages'
import { ErrorBox, Panel } from './ui'

const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical']

/** True/false positive with an optional comment. Stored for the eval dataset (WP-23). */
export function FeedbackPanel({ incident, canEdit }: { incident: Incident; canEdit: boolean }) {
  const { t } = useI18n()
  const current = incident.feedback
  const [verdict, setVerdict] = useState<Verdict | null>(current?.verdict ?? null)
  const [note, setNote] = useState(current?.note ?? '')
  const [severity, setSeverity] = useState<Severity>(current?.severity ?? incident.severity)
  const [playbook, setPlaybook] = useState(current?.playbook ?? incident.triage?.suggested_playbook ?? 'investigate')
  const [saved, setSaved] = useState(false)
  const save = useFeedback(incident.id)

  const submit = (e: { preventDefault: () => void }) => {
    e.preventDefault()
    if (!verdict) return
    setSaved(false)
    save.mutate(
      verdict === 'true_positive'
        ? { verdict, note: note.trim(), severity, playbook }
        : { verdict, note: note.trim() },
      { onSuccess: () => { setSaved(true) } },
    )
  }

  return (
    <Panel id="feedback-title" title={t('feedback.title')}>
      {current && (
        <p className="muted small" data-testid="feedback-current">
          Marked as <strong>{label(current.verdict)}</strong>
          {current.at ? ` on ${formatTime(current.at)}` : ''}.
        </p>
      )}
      {!canEdit ? (
        !current && <p className="muted small">No verdict yet. An admin records it.</p>
      ) : (
        <form onSubmit={submit} className="feedback">
          <fieldset className="verdicts">
            <legend className="sr-only">Verdict</legend>
            <label className={`choice${verdict === 'true_positive' ? ' on' : ''}`}>
              <input
                type="radio"
                name="verdict"
                value="true_positive"
                checked={verdict === 'true_positive'}
                onChange={() => { setVerdict('true_positive') }}
              />
              True positive
            </label>
            <label className={`choice${verdict === 'false_positive' ? ' on' : ''}`}>
              <input
                type="radio"
                name="verdict"
                value="false_positive"
                checked={verdict === 'false_positive'}
                onChange={() => { setVerdict('false_positive') }}
              />
              False positive
            </label>
          </fieldset>
          {verdict === 'true_positive' && (
            <div className="grid-2">
              <label className="field">
                <span>Right severity</span>
                <select value={severity} onChange={(e) => { setSeverity(e.target.value as Severity) }}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                </select>
              </label>
              <label className="field">
                <span>Right response</span>
                <select value={playbook} onChange={(e) => { setPlaybook(e.target.value) }}>
                  {PLAYBOOKS.map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}
                </select>
              </label>
            </div>
          )}
          <label className="field">
            <span>Comment (optional)</span>
            <textarea rows={2} maxLength={500} value={note} onChange={(e) => { setNote(e.target.value) }} />
          </label>
          {save.isError && <ErrorBox error={save.error} />}
          <div className="form-actions">
            <button type="submit" className="btn primary" disabled={!verdict || save.isPending}>
              Save verdict
            </button>
            {saved && <span className="ok-text" role="status">Saved</span>}
          </div>
          <p className="muted small">
            Verdicts are kept for tuning and for the labeled dataset. They do not change the
            incident&apos;s status.
          </p>
        </form>
      )}
    </Panel>
  )
}
