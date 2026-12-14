export interface WordRevealHeadingProps {
  text: string;
  as?: 'h1' | 'h2' | 'h3' | 'h4';
  className?: string;
  staggerMs?: number;
  initialDelayMs?: number;
}

export function WordRevealHeading({
  text,
  as: Tag = 'h1',
  className = '',
  staggerMs = 65,
  initialDelayMs = 0,
}: WordRevealHeadingProps) {
  const words = text.trim().split(/\s+/).filter(Boolean);
  const headingClassName = className
    ? `rs-word-reveal-heading ${className}`
    : 'rs-word-reveal-heading';

  return (
    <Tag className={headingClassName} aria-label={text}>
      {words.map((word, index) => (
        <span key={`${word}-${index}`} aria-hidden="true">
          <span
            className="rs-word-reveal-item"
            style={{
              animationDelay: `${initialDelayMs + index * staggerMs}ms`,
            }}
          >
            {word}
          </span>
          {index < words.length - 1 ? ' ' : ''}
        </span>
      ))}
    </Tag>
  );
}
