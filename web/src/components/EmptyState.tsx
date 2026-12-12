export function EmptyState({
  title,
  art,
  children,
}: {
  title: string;
  art?: string;
  children: string;
}) {
  return (
    <div className="empty">
      {art ? <img className="empty-art" src={art} alt="" /> : null}
      <strong>{title}</strong>
      {children}
    </div>
  );
}

export function StatusMessage({
  message,
  error = false,
}: {
  message: string;
  error?: boolean;
}) {
  return <div className={`status${error ? " is-error" : ""}`}>{message}</div>;
}
