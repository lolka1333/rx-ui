//! Shared form widgets for the inbound editor — Section header,
//! ChipGroup multi-select, HTTP-header list editor, and the
//! `Form.Item` helpers (Input / Number / Select / Switch / range pair
//! with unit-suffix variants). Previously split across four files in
//! `ui/`; consolidated here because every consumer pulled from at
//! least two of them and the per-widget files had more comment
//! header than implementation.

import { useMemo, type CSSProperties, type ReactNode } from 'react';
import type { FormItemProps } from 'antd';
import {
  AutoComplete,
  Button,
  Collapse,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Typography,
  theme,
} from 'antd';
import { DeleteOutlined, PlusOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';

// =============================================================================
// Section — collapsible block with the consistent panel-header treatment
// used across the form (Sniffing, XHTTP Advanced, QUIC tuning, Encryption).
// =============================================================================

interface SectionProps {
  itemKey: string;
  labelKey: string;
  children: ReactNode;
}

export function Section({ itemKey, labelKey, children }: SectionProps) {
  const { t } = useTranslation();
  return (
    <Collapse
      ghost
      style={{
        marginTop: 12,
        marginBottom: 0,
        paddingTop: 4,
        borderTop: '1px solid var(--border)',
      }}
      items={[
        {
          key: itemKey,
          label: (
            <Typography.Text strong style={{ fontSize: 15 }}>
              {t(labelKey)}
            </Typography.Text>
          ),
          children,
          // Mount the fields with the form, not with the first click. A
          // `Form.Item` that has never been rendered is not registered, and an
          // unregistered field is one `validateFields` does not check — so a
          // rule sitting in a collapsed section silently did not exist. That
          // cuts both ways: a required field nobody filled sailed through, and
          // a field that WAS invalid failed the submit with its message hidden
          // inside the collapsed panel, which reads as "Save does nothing".
          // `revealField` below is the other half: it opens whatever hides the
          // offending field.
          forceRender: true,
        },
      ]}
    />
  );
}

// =============================================================================
// ChipGroup — multi-select chip strip. Controlled (`value` / `onChange`) so a
// `Form.Item` wires it like a Checkbox.Group; visually a row of accent-coloured
// pills matching the segmented Encryption / Flow buttons.
// =============================================================================

interface ChipGroupProps {
  /** Injected by the enclosing `Form.Item` so its `<label for=>` resolves
   *  to a real labelable element. We hang it on the first `<button>` —
   *  a `<div>` would trip Chrome's a11y audit. */
  id?: string;
  value?: string[];
  onChange?: (next: string[]) => void;
  options: { value: string; label: string }[];
}

export function ChipGroup({ id, value, onChange, options }: ChipGroupProps) {
  const { token } = theme.useToken();
  const selected = value ?? [];
  const toggle = (val: string) => {
    const next = selected.includes(val)
      ? selected.filter((v) => v !== val)
      : [...selected, val];
    onChange?.(next);
  };
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
      {options.map((opt, idx) => {
        const active = selected.includes(opt.value);
        return (
          <button
            key={opt.value}
            id={idx === 0 ? id : undefined}
            type="button"
            onClick={() => toggle(opt.value)}
            style={{
              padding: '4px 14px',
              borderRadius: 999,
              fontSize: 13,
              lineHeight: '20px',
              fontWeight: active ? 600 : 500,
              cursor: 'pointer',
              border: `1px solid ${active ? token.colorPrimary : token.colorBorder}`,
              background: active ? token.colorPrimary : 'transparent',
              color: active ? token.colorTextLightSolid : token.colorTextSecondary,
              transition:
                'background 0.18s ease, color 0.18s ease, border-color 0.18s ease',
            }}
            onMouseEnter={(e) => {
              if (!active) {
                e.currentTarget.style.borderColor = token.colorPrimaryBorderHover;
                e.currentTarget.style.color = token.colorText;
              }
            }}
            onMouseLeave={(e) => {
              if (!active) {
                e.currentTarget.style.borderColor = token.colorBorder;
                e.currentTarget.style.color = token.colorTextSecondary;
              }
            }}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

// =============================================================================
// HeaderListField — HTTP-header key/value editor used by the WS/XHTTP tabs.
// =============================================================================

interface HeaderListFieldProps {
  /** Form field name (e.g. `ws_headers`, `xhttp_headers`). */
  name: string;
}

export function HeaderListField({ name }: HeaderListFieldProps) {
  const { t } = useTranslation();
  return (
    <Form.List name={name}>
      {(fields, { add, remove }) => (
        <>
          {fields.map((field) => (
            <div
              key={field.key}
              style={{ display: 'flex', gap: 8, marginBottom: 8 }}
            >
              <Form.Item
                name={[field.name, 'name']}
                style={{ flex: 1, marginBottom: 0 }}
              >
                <Input placeholder={t('inbounds.xhttpHeaderName')} />
              </Form.Item>
              <Form.Item
                name={[field.name, 'value']}
                style={{ flex: 2, marginBottom: 0 }}
              >
                <Input placeholder={t('inbounds.xhttpHeaderValue')} />
              </Form.Item>
              <Button
                type="text"
                danger
                size="small"
                icon={<DeleteOutlined />}
                onClick={() => remove(field.name)}
              />
            </div>
          ))}
          <Button
            type="dashed"
            size="small"
            icon={<PlusOutlined />}
            onClick={() => add({ name: '', value: '' })}
            block
          >
            {t('inbounds.xhttpHeaderAdd')}
          </Button>
        </>
      )}
    </Form.List>
  );
}

// =============================================================================
// Form.Item wrappers — `labelKey`/`tooltipKey` take i18n keys (not translated
// strings) so each helper owns its own `useTranslation`. `last` flag flips
// the bottom margin to 0 for the final row in a section.
// =============================================================================

interface FieldProps {
  name: string;
  labelKey: string;
  tooltipKey?: string;
  last?: boolean;
  rules?: FormItemProps['rules'];
  /** Grey out the input when the setting doesn't apply in the current mode. */
  disabled?: boolean;
}

export function RangeField({ name, labelKey, tooltipKey, last }: FieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <Input placeholder={t('inbounds.xhttpRangeHint')} />
    </Form.Item>
  );
}

interface SelectFieldProps extends FieldProps {
  options: { value: string; label: string }[];
}

export function SelectField({
  name,
  labelKey,
  tooltipKey,
  options,
  last,
  disabled,
}: SelectFieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <Select options={options} disabled={disabled} />
    </Form.Item>
  );
}

export function NumberField({ name, labelKey, tooltipKey, last }: FieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <InputNumber min={0} />
    </Form.Item>
  );
}

export function InputField({ name, labelKey, tooltipKey, last, rules, disabled }: FieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      rules={rules}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <Input disabled={disabled} />
    </Form.Item>
  );
}

// Free-text input with a dropdown of preset suggestions. Unlike `SelectField`
// the operator can ALSO type a value that isn't in the list — for fields that
// take a known preset OR a custom string (e.g. XHTTP `sessionIDTable`: a
// predefined alphabet name or a custom ASCII set). Typing filters the presets
// by case-insensitive substring; whatever is typed is kept as the value.
interface AutoCompleteFieldProps extends FieldProps {
  options: { value: string; label?: string }[];
  placeholderKey?: string;
}

export function AutoCompleteField({
  name,
  labelKey,
  tooltipKey,
  options,
  placeholderKey,
  last,
  rules,
}: AutoCompleteFieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      rules={rules}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <AutoComplete
        options={options}
        style={{ width: '100%' }}
        showSearch={{
          filterOption: (input, option) =>
            String(option?.value ?? '')
              .toLowerCase()
              .includes(input.toLowerCase()),
        }}
      >
        {/* Its own input: the one rc-select builds carries
            `autocomplete="new-password"`, which Chrome reads as a password box
            and answers with saved passwords on top of the suggestions. */}
        <Input
          allowClear
          autoComplete="off"
          placeholder={placeholderKey ? t(placeholderKey) : undefined}
        />
      </AutoComplete>
    </Form.Item>
  );
}

export function SwitchField({ name, labelKey, tooltipKey, last }: FieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      valuePropName="checked"
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <Switch size="small" />
    </Form.Item>
  );
}

// =============================================================================
// AddonLabel — non-interactive label that looks like antd's deprecated
// Input/InputNumber `addonBefore`/`addonAfter`. antd v6 deprecated those props
// in favour of composing inside `Space.Compact`; this IS that composed piece.
// `side` picks which edge merges (borderless, square corners) with the
// neighbouring control so the pair reads as one rounded control.
// =============================================================================

export function AddonLabel({
  side,
  children,
}: {
  side: 'before' | 'after';
  children: ReactNode;
}) {
  const { token } = theme.useToken();
  // Memoize on primitive token fields rather than the `token` object — antd's
  // `useToken` returns a fresh object every render, so `[token]` would
  // invalidate immediately and the memo would do nothing.
  const style = useMemo<CSSProperties>(() => {
    const base: CSSProperties = {
      flex: '0 0 auto',
      display: 'inline-flex',
      alignItems: 'center',
      justifyContent: 'center',
      height: token.controlHeight,
      paddingInline: 10,
      border: `${token.lineWidth}px solid ${token.colorBorder}`,
      background: token.colorFillTertiary,
      color: token.colorTextSecondary,
      fontSize: token.fontSize,
      lineHeight: 1,
      whiteSpace: 'nowrap',
      userSelect: 'none',
    };
    if (side === 'after') {
      // Drop the left border + left rounding so it merges with the control
      // on its left.
      base.borderInlineStart = 0;
      base.borderStartEndRadius = token.borderRadius;
      base.borderEndEndRadius = token.borderRadius;
    } else {
      // Mirror image — merge with the control on its right.
      base.borderInlineEnd = 0;
      base.borderStartStartRadius = token.borderRadius;
      base.borderEndStartRadius = token.borderRadius;
    }
    return base;
  }, [
    side,
    token.controlHeight,
    token.lineWidth,
    token.colorBorder,
    token.borderRadius,
    token.colorFillTertiary,
    token.colorTextSecondary,
    token.fontSize,
  ]);
  return <span style={style}>{children}</span>;
}

// =============================================================================
// NumberWithUnit — InputNumber + a unit suffix (via AddonLabel), styled to look
// like one control (a plain <Input> suffix ignores width:auto and grabs ~180px).
// =============================================================================

interface NumberWithUnitProps {
  value?: number | null;
  onChange?: (v: number | null) => void;
  unit: string;
  min?: number;
  placeholder?: string;
}

// Hoisted so the InputNumber's style identity is stable across renders —
// antd diffs by reference, and a new object every render forces extra work
// even though the values are unchanged.
const NUMBER_FLEX_STYLE = { flex: 1, minWidth: 0 } as const;

function NumberWithUnit({ value, onChange, unit, min, placeholder }: NumberWithUnitProps) {
  return (
    <Space.Compact block>
      <InputNumber
        value={value}
        onChange={onChange}
        min={min}
        placeholder={placeholder}
        // `flex: 1` + `minWidth: 0` lets the number input claim all the
        // space the unit-suffix doesn't take. Plain `width: 100%` collapses
        // here because InputNumber's wrapper has `flex: 0 1 auto` by
        // default inside `Space.Compact`.
        style={NUMBER_FLEX_STYLE}
      />
      <AddonLabel side="after">{unit}</AddonLabel>
    </Space.Compact>
  );
}

// =============================================================================
// Layout helpers — paired side-by-side rows and range (min/max) pair.
// =============================================================================

/** Two fields on one line, each with its own label. The layout lives in CSS
 *  (`.app-field-row`) so the row is one named thing rather than a flex literal
 *  repeated at every call site — the outbound form alone had fourteen.
 *  `wrap` is for a row of three: on a phone a third of the line is too narrow
 *  for a label and its value, so there the row breaks in two instead. */
export function SideBySide({ children, wrap }: { children: ReactNode; wrap?: boolean }) {
  return <div className={wrap ? 'app-field-row is-wrap' : 'app-field-row'}>{children}</div>;
}

interface RangePairProps {
  labelKey: string;
  tooltipKey?: string;
  minName: string;
  maxName: string;
  last?: boolean;
  /** Both ends required, `min` at least `floor`, `max` not below `min`. Off
   *  by default: most ranges here are optional knobs where empty means "the
   *  core's default". On for one whose empty ends silently mean something
   *  else, so the gap is caught before it is saved. */
  required?: { floor: number; messageKey: string };
}

/** Two `InputNumber`s side-by-side under one shared label. Convention for
 *  any `[min, max]` knob set as a single range. */
export function RangePair({
  labelKey,
  tooltipKey,
  minName,
  maxName,
  last,
  required,
}: RangePairProps) {
  const { t } = useTranslation();
  const message = required ? t(required.messageKey) : '';
  return (
    <Form.Item
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      required={!!required}
      style={{ marginBottom: last ? 0 : 12 }}
    >
      <SideBySide>
        <Form.Item
          name={minName}
          noStyle
          rules={required ? [{ required: true, type: 'number', min: required.floor, message }] : []}
        >
          <InputNumber min={required?.floor ?? 0} placeholder="min" />
        </Form.Item>
        <Form.Item
          name={maxName}
          noStyle
          dependencies={required ? [minName] : []}
          rules={
            required
              ? [
                  ({ getFieldValue }) => ({
                    // One message under the pair, not two: while `min` is
                    // empty its own rule already says what is missing.
                    validator: (_, value: number | null) => {
                      const min = getFieldValue(minName) as number | null;
                      if (min == null) return Promise.resolve();
                      return value != null && value >= min
                        ? Promise.resolve()
                        : Promise.reject(new Error(message));
                    },
                  }),
                ]
              : []
          }
        >
          <InputNumber min={required?.floor ?? 0} placeholder="max" />
        </Form.Item>
      </SideBySide>
    </Form.Item>
  );
}

interface NumberWithUnitFieldProps {
  name: string;
  labelKey: string;
  tooltipKey?: string;
  unit: string;
  placeholder?: string;
  min?: number;
  rules?: FormItemProps['rules'];
}

/** Half-row `Form.Item` carrying a `NumberWithUnit`. Pair two of them inside
 *  a `SideBySide` to lay out QUIC-style "left value / right value" rows
 *  where each side has its own label, tooltip, and placeholder. */
export function NumberUnitField({
  name,
  labelKey,
  tooltipKey,
  unit,
  placeholder,
  min = 0,
  rules,
}: NumberWithUnitFieldProps) {
  const { t } = useTranslation();
  return (
    <Form.Item
      name={name}
      label={t(labelKey)}
      tooltip={tooltipKey ? t(tooltipKey) : undefined}
      rules={rules}
      style={{ flex: 1 }}
    >
      <NumberWithUnit min={min} placeholder={placeholder} unit={unit} />
    </Form.Item>
  );
}

/** Subsection heading inside a form: a hairline, then the name. The forms in
 *  this panel group fields this way rather than with a `Divider` — a divider
 *  puts a stub of rail to the left of its title, which reads as a rendering
 *  slip when it sits between ordinary labelled fields. */
export function SubHeader({ children }: { children: ReactNode }) {
  return (
    <div
      style={{
        marginTop: 8,
        marginBottom: 12,
        paddingTop: 10,
        borderTop: '1px solid var(--border)',
      }}
    >
      <Typography.Text strong style={{ fontSize: 14 }}>
        {children}
      </Typography.Text>
    </div>
  );
}
