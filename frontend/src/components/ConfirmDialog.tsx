import { useEffect, useId, useRef, useState, type ReactNode } from 'react'

interface Props {
  title: string
  children: ReactNode
  confirmLabel: string
  /** When set, the user has to type this exact text to enable the confirm button. */
  typeToConfirm?: string
  /** Show a note field (e.g. a reason for rejecting). */
  withNote?: boolean
  noteRequired?: boolean
  danger?: boolean
  busy?: boolean
  onConfirm: (note: string) => void
  onCancel: () => void
}

/** A modal built on <dialog>: focus is trapped, Escape cancels. */
export function ConfirmDialog(props: Props) {
  const ref = useRef<HTMLDialogElement>(null)
  const [typed, setTyped] = useState('')
  const [note, setNote] = useState('')
  const typeId = useId()
  const noteId = useId()

  useEffect(() => {
    const dialog = ref.current
    if (!dialog || dialog.open) return
    if (typeof dialog.showModal === 'function') dialog.showModal()
    else dialog.setAttribute('open', '')  // old browsers and jsdom
  }, [])

  const typedOk = !props.typeToConfirm || typed.trim() === props.typeToConfirm
  const noteOk = !props.noteRequired || note.trim().length > 0
  const ready = typedOk && noteOk && !props.busy

  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby={`${typeId}-title`}
      onCancel={(e) => {
        e.preventDefault()
        if (!props.busy) props.onCancel()
      }}
    >
      <form
        method="dialog"
        onSubmit={(e) => {
          e.preventDefault()
          if (ready) props.onConfirm(note.trim())
        }}
      >
        <h2 id={`${typeId}-title`}>{props.title}</h2>
        <div className="dialog-body">{props.children}</div>
        {props.typeToConfirm && (
          <label htmlFor={typeId} className="field">
            <span>
              Type <code>{props.typeToConfirm}</code> to confirm
            </span>
            <input
              id={typeId}
              value={typed}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => { setTyped(e.target.value) }}
            />
          </label>
        )}
        {props.withNote && (
          <label htmlFor={noteId} className="field">
            <span>Note{props.noteRequired ? '' : ' (optional)'}</span>
            <textarea
              id={noteId}
              rows={2}
              maxLength={500}
              value={note}
              onChange={(e) => { setNote(e.target.value) }}
            />
          </label>
        )}
        <div className="dialog-actions">
          <button type="button" className="btn" onClick={props.onCancel} disabled={props.busy}>
            Cancel
          </button>
          <button type="submit" className={`btn ${props.danger ? 'danger' : 'primary'}`} disabled={!ready}>
            {props.busy ? 'Working…' : props.confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  )
}
