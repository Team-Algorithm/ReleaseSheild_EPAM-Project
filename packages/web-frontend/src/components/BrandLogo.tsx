export interface BrandLogoProps {
  className?: string;
}

export function BrandLogo({ className = '' }: BrandLogoProps) {
  return (
    <div className={className ? `rs-brand-box ${className}` : 'rs-brand-box'}>
      <svg
        className="rs-brand-emblem"
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="rsCircleGrad" x1="8" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#3B4BFF" />
            <stop offset="100%" stopColor="#2433E8" />
          </linearGradient>
        </defs>
        <circle cx="20" cy="20" r="19" fill="url(#rsCircleGrad)" />
        <path
          d="M20 9.6C20.8 14.3 22 15.5 26.7 16.3C22 17.1 20.8 18.3 20 23C19.2 18.3 18 17.1 13.3 16.3C18 15.5 19.2 14.3 20 9.6Z"
          fill="#FFFFFF"
        />
        <path
          d="M12.4 23.4A8.8 8.8 0 0 0 27.6 23.4"
          stroke="#FFFFFF"
          strokeWidth="3.4"
          strokeLinecap="round"
        />
      </svg>
      <span className="rs-brand-wordmark">releaseshield</span>
    </div>
  );
}
