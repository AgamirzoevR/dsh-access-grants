/** Editor for session profiles: titles, stricter default action and rule tightenings. */

import { useId, useState, type ReactElement } from 'react'
import type { Action } from '../../core/index.ts'
import type { PolicyIssueLocation, ProfileFormState, RuleFormState, TighteningFormState } from '../policy-form.ts'
import {
  actionLabel,
  duplicateProfileForm,
  newProfileForm,
  nextTighteningAction,
  profileFormDisplayTitle,
  ruleActionChoices,
  type Translate,
} from '../model.ts'

function profileWithDefaultAction(profile: ProfileFormState, action: Action | ''): ProfileFormState {
  const base = { id: profile.id, titleEn: profile.titleEn, titleRu: profile.titleRu, rules: profile.rules }
  return action === '' ? base : { ...base, defaultAction: action }
}

export interface ProfilesEditorProps {
  readonly t: Translate
  readonly locale: 'en' | 'ru'
  readonly profiles: readonly ProfileFormState[]
  readonly rules: readonly RuleFormState[]
  readonly policyDefaultAction: Action
  readonly disabled: boolean
  readonly issueLocations: readonly PolicyIssueLocation[]
  readonly onChange: (profiles: readonly ProfileFormState[]) => void
}

export function ProfilesEditor(props: ProfilesEditorProps): ReactElement {
  const { t, locale, profiles, rules, policyDefaultAction, disabled, issueLocations, onChange } = props
  const baseId = useId()
  const [editingIndex, setEditingIndex] = useState<number | null>(null)

  const profileLocations = issueLocations.filter(location => location.target === 'profile')
  const locationsFor = (index: number): readonly PolicyIssueLocation[] =>
    profileLocations.filter(location => location.index === index)
  const listInvalid = profileLocations.some(location => location.index === undefined)

  const updateProfile = (index: number, next: ProfileFormState): void => {
    onChange(profiles.map((profile, itemIndex) => itemIndex === index ? next : profile))
  }

  const addProfile = (): void => {
    const profile = newProfileForm(profiles)
    onChange([...profiles, profile])
    setEditingIndex(profiles.length)
  }

  const duplicateProfile = (index: number): void => {
    const source = profiles[index]
    if (source === undefined) return
    const copy = duplicateProfileForm(source, profiles)
    const next = [...profiles.slice(0, index + 1), copy, ...profiles.slice(index + 1)]
    onChange(next)
    if (editingIndex !== null && editingIndex > index) setEditingIndex(editingIndex + 1)
  }

  const deleteProfile = (index: number): void => {
    onChange(profiles.filter((_, itemIndex) => itemIndex !== index))
    if (editingIndex === index) setEditingIndex(null)
    else if (editingIndex !== null && editingIndex > index) setEditingIndex(editingIndex - 1)
  }

  const updateTightening = (profileIndex: number, rowIndex: number, next: TighteningFormState): void => {
    const profile = profiles[profileIndex]
    if (profile === undefined) return
    updateProfile(profileIndex, {
      ...profile,
      rules: profile.rules.map((item, itemIndex) => itemIndex === rowIndex ? next : item),
    })
  }

  const removeTightening = (profileIndex: number, rowIndex: number): void => {
    const profile = profiles[profileIndex]
    if (profile === undefined) return
    updateProfile(profileIndex, {
      ...profile,
      rules: profile.rules.filter((_, itemIndex) => itemIndex !== rowIndex),
    })
  }

  const addTightening = (profileIndex: number): void => {
    const profile = profiles[profileIndex]
    if (profile === undefined) return
    const used = new Set(profile.rules.map(tightening => tightening.ruleId))
    const available = rules.find(rule => !used.has(rule.id))
    if (available === undefined) return
    updateProfile(profileIndex, {
      ...profile,
      rules: [...profile.rules, { ruleId: available.id, action: nextTighteningAction(available.action) }],
    })
  }

  const editingProfile = editingIndex === null ? undefined : profiles[editingIndex]
  const editingLocations = editingIndex === null ? [] : locationsFor(editingIndex)
  const fieldInvalid = (field: string): boolean => editingLocations.some(location => location.field === field)
  const defaultActionChoices = ruleActionChoices(policyDefaultAction)

  return (
    <section className="ag-stack" data-access-grants="profiles-editor">
      <div className="ag-row ag-row--between">
        <h3>{t('settings.profiles.title')}</h3>
        <button
          type="button"
          className="ag-btn ag-btn--sm"
          disabled={disabled}
          data-access-grants="profile-add"
          onClick={addProfile}
        >
          {t('profiles.add')}
        </button>
      </div>
      {profiles.length === 0
        ? <div className="ag-subtle">{t('settings.profiles.none')}</div>
        : (
          <div
            className={`ag-rule-list${listInvalid ? ' ag-rule-list--invalid' : ''}`}
            data-access-grants="profile-list"
          >
            {profiles.map((profile, index) => {
              const invalid = locationsFor(index).length > 0
              return (
                <div
                  key={`${String(index)}:${profile.id}`}
                  className={`ag-rule-card${invalid ? ' ag-rule-card--invalid' : ''}${editingIndex === index ? ' ag-rule-card--editing' : ''}`}
                  data-access-grants="profile-item"
                  data-profile-index={index}
                  data-invalid={invalid ? 'true' : undefined}
                >
                  <div className="ag-rule-main">
                    <span className="ag-rule-title">{profileFormDisplayTitle(profile, locale)}</span>
                    <span className="ag-code ag-subtle">{profile.id || '—'}</span>
                  </div>
                  <div className="ag-meta-grid">
                    <span className="ag-meta-label">{t('settings.profiles.defaultAction')}</span>
                    <span>
                      {profile.defaultAction === undefined ? '—' : actionLabel(profile.defaultAction, t)}
                    </span>
                    <span className="ag-meta-label">{t('settings.profiles.rules')}</span>
                    <span>
                      {profile.rules.length === 0
                        ? '—'
                        : profile.rules.map((tightening, rowIndex) => (
                          <div key={`${String(rowIndex)}:${tightening.ruleId}`} className="ag-code">
                            {tightening.ruleId || '—'}: {actionLabel(tightening.action, t)}
                          </div>
                        ))}
                    </span>
                  </div>
                  <div className="ag-rule-actions">
                    <button
                      type="button"
                      className="ag-btn ag-btn--sm"
                      disabled={disabled}
                      aria-label={t('profiles.editAria', { id: profile.id || '—' })}
                      data-access-grants="profile-edit"
                      onClick={() => { setEditingIndex(index) }}
                    >
                      {t('common.edit')}
                    </button>
                    <button
                      type="button"
                      className="ag-btn ag-btn--sm"
                      disabled={disabled}
                      aria-label={t('profiles.duplicateAria', { id: profile.id || '—' })}
                      data-access-grants="profile-duplicate"
                      onClick={() => { duplicateProfile(index) }}
                    >
                      {t('common.duplicate')}
                    </button>
                    <button
                      type="button"
                      className="ag-btn ag-btn--danger ag-btn--sm"
                      disabled={disabled}
                      aria-label={t('profiles.deleteAria', { id: profile.id || '—' })}
                      data-access-grants="profile-delete"
                      onClick={() => { deleteProfile(index) }}
                    >
                      {t('common.delete')}
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}

      {editingProfile !== undefined && editingIndex !== null
        ? (
          <section
            className="ag-rule-card ag-rule-editor"
            data-access-grants="profile-editor"
            aria-label={t('profiles.editor.title', { id: editingProfile.id || '—' })}
          >
            <h4 className="ag-section-title" style={{ margin: 0 }}>
              {t('profiles.editor.title', { id: editingProfile.id || '—' })}
            </h4>
            <div className="ag-grid-2">
              <label className="ag-field" htmlFor={`${baseId}-profile-id`}>
                <span className="ag-field-label">{t('profiles.id')}</span>
                <input
                  id={`${baseId}-profile-id`}
                  className={`ag-input${fieldInvalid('id') ? ' ag-input--invalid' : ''}`}
                  data-access-grants="profile-id"
                  value={editingProfile.id}
                  disabled={disabled}
                  spellCheck={false}
                  aria-invalid={fieldInvalid('id') || undefined}
                  onChange={(event) => {
                    updateProfile(editingIndex, { ...editingProfile, id: event.target.value })
                  }}
                />
              </label>
              <label className="ag-field" htmlFor={`${baseId}-profile-default-action`}>
                <span className="ag-field-label">{t('settings.profiles.defaultAction')}</span>
                <select
                  id={`${baseId}-profile-default-action`}
                  className={`ag-select${fieldInvalid('defaultAction') || (editingProfile.defaultAction !== undefined && !defaultActionChoices.includes(editingProfile.defaultAction)) ? ' ag-select--invalid' : ''}`}
                  data-access-grants="profile-default-action"
                  value={editingProfile.defaultAction ?? ''}
                  disabled={disabled}
                  aria-invalid={
                    fieldInvalid('defaultAction')
                    || (editingProfile.defaultAction !== undefined && !defaultActionChoices.includes(editingProfile.defaultAction))
                      ? true
                      : undefined
                  }
                  onChange={(event) => {
                    const value = event.target.value
                    updateProfile(editingIndex, profileWithDefaultAction(editingProfile, value === '' ? '' : value as Action))
                  }}
                >
                  <option value="">
                    {t('profiles.defaultActionInherit', { action: actionLabel(policyDefaultAction, t) })}
                  </option>
                  {defaultActionChoices.map(action => (
                    <option key={action} value={action}>{actionLabel(action, t)}</option>
                  ))}
                  {editingProfile.defaultAction !== undefined && !defaultActionChoices.includes(editingProfile.defaultAction)
                    ? (
                      <option value={editingProfile.defaultAction} disabled>
                        {actionLabel(editingProfile.defaultAction, t)} — {t('profiles.invalidChoice')}
                      </option>
                    )
                    : null}
                </select>
                {editingProfile.defaultAction !== undefined && !defaultActionChoices.includes(editingProfile.defaultAction)
                  ? <div className="ag-field-warn">{t('profiles.defaultActionInvalid')}</div>
                  : null}
              </label>
            </div>

            <div className="ag-grid-2">
              <label className="ag-field" htmlFor={`${baseId}-profile-title-en`}>
                <span className="ag-field-label">{t('profiles.titleEn')}</span>
                <input
                  id={`${baseId}-profile-title-en`}
                  className={`ag-input${fieldInvalid('title') || fieldInvalid('title.en') ? ' ag-input--invalid' : ''}`}
                  data-access-grants="profile-title-en"
                  value={editingProfile.titleEn}
                  disabled={disabled}
                  aria-invalid={fieldInvalid('title') || fieldInvalid('title.en') || undefined}
                  onChange={(event) => {
                    updateProfile(editingIndex, { ...editingProfile, titleEn: event.target.value })
                  }}
                />
              </label>
              <label className="ag-field" htmlFor={`${baseId}-profile-title-ru`}>
                <span className="ag-field-label">{t('profiles.titleRu')}</span>
                <input
                  id={`${baseId}-profile-title-ru`}
                  className={`ag-input${fieldInvalid('title') || fieldInvalid('title.ru') ? ' ag-input--invalid' : ''}`}
                  data-access-grants="profile-title-ru"
                  value={editingProfile.titleRu}
                  disabled={disabled}
                  aria-invalid={fieldInvalid('title') || fieldInvalid('title.ru') || undefined}
                  onChange={(event) => {
                    updateProfile(editingIndex, { ...editingProfile, titleRu: event.target.value })
                  }}
                />
              </label>
            </div>
            <div className="ag-field-hint">{t('profiles.titleHint')}</div>

            <fieldset className={`ag-fieldset${fieldInvalid('rules') ? ' ag-fieldset--invalid' : ''}`}>
              <legend>{t('settings.profiles.rules')}</legend>
              <div className="ag-row ag-row--between">
                {rules.length === 0
                  ? <span className="ag-subtle">{t('profiles.noRules')}</span>
                  : <span className="ag-subtle">{t('settings.profiles.rules')}</span>}
                <button
                  type="button"
                  className="ag-btn ag-btn--sm"
                  disabled={disabled || rules.length === 0 || rules.every(rule => editingProfile.rules.some(item => item.ruleId === rule.id))}
                  data-access-grants="profile-add-tightening"
                  onClick={() => { addTightening(editingIndex) }}
                >
                  {t('profiles.addTightening')}
                </button>
              </div>
              {editingProfile.rules.length === 0
                ? <div className="ag-subtle">{t('profiles.noTightenings')}</div>
                : (
                  <div className="ag-stack">
                    {editingProfile.rules.map((tightening, rowIndex) => {
                      const selectedRule = rules.find(rule => rule.id === tightening.ruleId)
                      const validActions = selectedRule === undefined ? null : ruleActionChoices(selectedRule.action)
                      const actionInvalid = validActions !== null && !validActions.includes(tightening.action)
                      const rowInvalid = editingLocations.some(location =>
                        (location.field === 'rules'
                          || (location.field !== undefined && location.field.startsWith('rules.')))
                        && (location.itemIndex === undefined || location.itemIndex === rowIndex))
                      const ruleFieldInvalid = editingLocations.some(location =>
                        location.field === 'rules.ruleId'
                        && (location.itemIndex === undefined || location.itemIndex === rowIndex))
                      const actionFieldInvalid = editingLocations.some(location =>
                        location.field === 'rules.action'
                        && (location.itemIndex === undefined || location.itemIndex === rowIndex))
                      return (
                        <div
                          key={`${String(rowIndex)}:${tightening.ruleId}`}
                          className={`ag-tightening-row${rowInvalid ? ' ag-rule-card--invalid' : ''}`}
                          data-access-grants="profile-tightening-row"
                        >
                          <label className="ag-field">
                            <span className="ag-field-label">{t('profiles.rule')}</span>
                            <select
                              className={`ag-select${ruleFieldInvalid ? ' ag-select--invalid' : ''}`}
                              data-access-grants="profile-tightening-rule"
                              aria-label={`${t('profiles.rule')} ${String(rowIndex + 1)}`}
                              value={tightening.ruleId}
                              disabled={disabled || rules.length === 0}
                              aria-invalid={ruleFieldInvalid || undefined}
                              onChange={(event) => {
                                const ruleId = event.target.value
                                const nextRule = rules.find(rule => rule.id === ruleId)
                                const action = nextRule !== undefined
                                  && !ruleActionChoices(nextRule.action).includes(tightening.action)
                                  ? nextTighteningAction(nextRule.action)
                                  : tightening.action
                                updateTightening(editingIndex, rowIndex, { ruleId, action })
                              }}
                            >
                              {rules.some(rule => rule.id === tightening.ruleId)
                                ? null
                                : (
                                  <option value={tightening.ruleId} disabled>
                                    {tightening.ruleId || '—'} ({t('profiles.ruleUnknown')})
                                  </option>
                                )}
                              {rules.map((rule, ruleIndex) => (
                                <option key={`${String(ruleIndex)}:${rule.id}`} value={rule.id}>
                                  {rule.id || '—'}
                                </option>
                              ))}
                            </select>
                          </label>
                          <label className="ag-field">
                            <span className="ag-field-label">{t('profiles.tighteningAction')}</span>
                            <select
                              className={`ag-select${actionInvalid || actionFieldInvalid ? ' ag-select--invalid' : ''}`}
                              data-access-grants="profile-tightening-action"
                              aria-label={`${t('profiles.tighteningAction')} ${String(rowIndex + 1)}`}
                              value={tightening.action}
                              disabled={disabled || validActions === null}
                              aria-invalid={actionInvalid || actionFieldInvalid || undefined}
                              onChange={(event) => {
                                updateTightening(editingIndex, rowIndex, {
                                  ruleId: tightening.ruleId,
                                  action: event.target.value as Action,
                                })
                              }}
                            >
                              {validActions === null
                                ? <option value={tightening.action}>{actionLabel(tightening.action, t)}</option>
                                : validActions.map(action => (
                                  <option key={action} value={action}>{actionLabel(action, t)}</option>
                                ))}
                              {validActions !== null && actionInvalid
                                ? (
                                  <option value={tightening.action} disabled>
                                    {actionLabel(tightening.action, t)} — {t('profiles.invalidChoice')}
                                  </option>
                                )
                                : null}
                            </select>
                          </label>
                          <button
                            type="button"
                            className="ag-btn ag-btn--danger ag-btn--sm"
                            disabled={disabled}
                            aria-label={t('profiles.removeTighteningAria', { ruleId: tightening.ruleId || '—' })}
                            data-access-grants="profile-tightening-remove"
                            onClick={() => { removeTightening(editingIndex, rowIndex) }}
                          >
                            {t('common.remove')}
                          </button>
                          {actionInvalid
                            ? <div className="ag-field-warn ag-tightening-warning">{t('profiles.actionInvalid')}</div>
                            : null}
                        </div>
                      )
                    })}
                  </div>
                )}
            </fieldset>

            <div className="ag-form-actions">
              <button
                type="button"
                className="ag-btn ag-btn--sm"
                disabled={disabled}
                data-access-grants="profile-done"
                onClick={() => { setEditingIndex(null) }}
              >
                {t('common.done')}
              </button>
            </div>
          </section>
        )
        : null}
    </section>
  )
}
