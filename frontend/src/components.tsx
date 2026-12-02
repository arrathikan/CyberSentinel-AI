import type { ReactNode } from "react";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Database,
  Inbox,
  LoaderCircle,
} from "lucide-react";
import { ApiError } from "./api";

export const date = (value: string) =>
  new Date(value).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
export const score = (value: number | null) =>
  value === null ? "—" : value.toFixed(4);
export const titleCase = (value: string) =>
  value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());

export function Badge({ value }: { value: string }) {
  return (
    <span className={`badge badge-${value.toLowerCase()}`}>
      <span aria-hidden="true" />
      {titleCase(value)}
    </span>
  );
}
export function Heading({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-heading">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {actions}
    </header>
  );
}
export function Panel({
  title,
  detail,
  action,
  children,
}: {
  title: string;
  detail?: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h2>{title}</h2>
          {detail && <p>{detail}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}
export function State({
  message,
  kind = "empty",
  retry,
}: {
  message: string;
  kind?: "loading" | "error" | "empty" | "unavailable";
  retry?: () => void;
}) {
  const Icon =
    kind === "loading"
      ? LoaderCircle
      : kind === "error"
        ? AlertCircle
        : kind === "unavailable"
          ? Database
          : Inbox;
  return (
    <div
      className={`state state-${kind}`}
      role={kind === "error" ? "alert" : "status"}
    >
      <Icon aria-hidden="true" size={21} />
      <span>{message}</span>
      {retry && (
        <button type="button" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  );
}
export function QueryState({
  query,
  empty,
}: {
  query: { isPending: boolean; error: Error | null; refetch: () => unknown };
  empty: string;
}) {
  if (query.isPending)
    return <State kind="loading" message="Loading records…" />;
  if (query.error instanceof ApiError && query.error.status === 404)
    return <State message={empty} />;
  if (query.error)
    return (
      <State
        kind="error"
        message={query.error.message}
        retry={() => void query.refetch()}
      />
    );
  return <State message={empty} />;
}

export function DataTable({
  name,
  headers,
  rows,
}: {
  name: string;
  headers: string[];
  rows: { key: string | number; cells: ReactNode[] }[];
}) {
  return (
    <div className="table-wrap" role="region" aria-label={name} tabIndex={0}>
      <table>
        <thead>
          <tr>
            {headers.map((header) => (
              <th key={header} scope="col">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ key, cells }) => (
            <tr key={key}>
              {cells.map((cell, index) =>
                index === 0 ? (
                  <th key={headers[index]} scope="row">
                    {cell}
                  </th>
                ) : (
                  <td key={headers[index]}>{cell}</td>
                ),
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Pagination({
  offset,
  limit,
  total,
  setOffset,
}: {
  offset: number;
  limit: number;
  total: number;
  setOffset: (value: number) => void;
}) {
  return (
    <div className="pagination">
      <span>
        {total
          ? `${offset + 1}–${Math.min(offset + limit, total)} of ${total.toLocaleString()}`
          : "0 results"}
      </span>
      <div className="flex gap-2">
        <button
          type="button"
          aria-label="Previous page"
          disabled={offset === 0}
          onClick={() => setOffset(Math.max(0, offset - limit))}
        >
          <ChevronLeft size={16} />
        </button>
        <button
          type="button"
          aria-label="Next page"
          disabled={offset + limit >= total}
          onClick={() => setOffset(offset + limit)}
        >
          <ChevronRight size={16} />
        </button>
      </div>
    </div>
  );
}
