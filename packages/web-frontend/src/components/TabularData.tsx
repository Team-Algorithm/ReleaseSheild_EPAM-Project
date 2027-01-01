import { Fragment, type ReactNode } from 'react';

export interface TableColumn<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
}

interface TabularDataProps<T> {
  columns: TableColumn<T>[];
  rows: T[];
  getRowKey: (row: T) => string;
  title?: ReactNode;
  headerRight?: ReactNode;
  loading?: boolean;
  loadingMessage?: string;
  error?: string;
  emptyMessage?: string;
  selectedRowKey?: string | null;
  getRowTitle?: (row: T) => string | undefined;
  onRowClick?: (row: T) => void;
  expandedRowKey?: string | null;
  renderExpandedRow?: (row: T) => ReactNode;
  footer?: ReactNode;
}

export function TabularData<T>({
  columns,
  rows,
  getRowKey,
  title,
  headerRight,
  loading = false,
  loadingMessage = 'Loading...',
  error = '',
  emptyMessage = 'No data available.',
  selectedRowKey,
  getRowTitle,
  onRowClick,
  expandedRowKey,
  renderExpandedRow,
  footer,
}: TabularDataProps<T>) {
  function renderBody() {
    if (loading) return <p className="rs-activity-empty">{loadingMessage}</p>;
    if (error) return <p className="rs-activity-empty error">{error}</p>;
    if (rows.length === 0) return <p className="rs-activity-empty">{emptyMessage}</p>;

    return (
      <div className="rs-scans-table-scroll">
        <table className="rs-scans-table">
          <thead>
            <tr>
              {columns.map((column) => (
                <th key={column.key}>{column.header}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const rowKey = getRowKey(row);
              const showExpanded = expandedRowKey === rowKey && renderExpandedRow;

              return (
                <Fragment key={rowKey}>
                  <tr
                    className={selectedRowKey === rowKey ? 'selected' : undefined}
                    title={getRowTitle?.(row)}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                  >
                    {columns.map((column) => (
                      <td key={column.key}>{column.render(row)}</td>
                    ))}
                  </tr>
                  {showExpanded && (
                    <tr className="rs-finding-detail-row">
                      <td colSpan={columns.length}>{renderExpandedRow(row)}</td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div className="rs-scans-table-card">
      {(title || headerRight) && (
        <div className="rs-scans-table-head">
          {title ? <h3 className="rs-scans-table-title">{title}</h3> : <div />}
          {headerRight}
        </div>
      )}
      {renderBody()}
      {footer}
    </div>
  );
}
