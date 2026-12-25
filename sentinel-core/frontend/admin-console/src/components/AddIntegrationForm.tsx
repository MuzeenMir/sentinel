import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { failureReason } from "../services/containment";
import {
  INTEGRATION_TYPES,
  SEVERITIES,
  integrationsApi,
} from "../services/integrations";

export function AddIntegrationForm() {
  const client = useQueryClient();
  const [type, setType] = useState("slack");
  const [name, setName] = useState("");
  const [severity, setSeverity] = useState("high");
  const [values, setValues] = useState<Record<string, string>>({});
  const fields = INTEGRATION_TYPES[type].fields;
  const valueOf = (f: (typeof fields)[number]) =>
    values[f.key] ?? f.options?.[0].value ?? "";

  const add = useMutation({
    mutationFn: () =>
      integrationsApi.add({
        type,
        name: name.trim(),
        min_severity: severity,
        ...Object.fromEntries(fields.map((f) => [f.key, valueOf(f)])),
      }),
    onSuccess: () => {
      setName("");
      setValues({});
    },
    onSettled: () => client.invalidateQueries({ queryKey: ["integrations"] }),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    add.mutate();
  };

  return (
    <section aria-label="Add an integration" className="card p-5">
      <h2 className="text-sm font-semibold text-slate-200">
        Add an integration
      </h2>
      <form onSubmit={submit} className="mt-3 space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="text-sm text-slate-400">
            Type
            <select
              className="input-field mt-1"
              value={type}
              onChange={(e) => {
                setType(e.target.value);
                setValues({});
                add.reset();
              }}
            >
              {Object.entries(INTEGRATION_TYPES).map(([key, { label }]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm text-slate-400">
            Name
            <input
              className="input-field mt-1"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={100}
              required
            />
          </label>
          <label className="text-sm text-slate-400">
            Send alerts of
            <select
              className="input-field mt-1"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s === "critical" ? "critical only" : `${s} and above`}
                </option>
              ))}
            </select>
          </label>
          {fields.map((f) => (
            <label key={f.key} className="text-sm text-slate-400">
              {f.label}
              {f.optional && " (optional)"}
              {f.options ? (
                <select
                  className="input-field mt-1"
                  value={valueOf(f)}
                  onChange={(e) =>
                    setValues({ ...values, [f.key]: e.target.value })
                  }
                >
                  {f.options.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  className="input-field mt-1"
                  type={f.secret ? "password" : "text"}
                  value={valueOf(f)}
                  onChange={(e) =>
                    setValues({ ...values, [f.key]: e.target.value })
                  }
                  placeholder={f.placeholder}
                  autoComplete={f.secret ? "new-password" : "off"}
                  spellCheck={false}
                  required={!f.optional}
                />
              )}
            </label>
          ))}
        </div>
        <button type="submit" className="btn-primary" disabled={add.isPending}>
          Add
        </button>
      </form>
      {add.isError && (
        <p role="alert" className="mt-3 text-sm text-red-400">
          Not added. {failureReason(add.error)}
        </p>
      )}
    </section>
  );
}
