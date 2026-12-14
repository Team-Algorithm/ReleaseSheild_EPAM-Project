import { useEffect, useState } from 'react';
import { LandingPage } from './pages/LandingPage';
import { SignInPage } from './pages/SignInPage';
import { DashboardPage } from './pages/DashboardPage';

type ActivePage = 'landing' | 'signin' | 'dashboard';

function getPageFromHash(): ActivePage {
  if (window.location.hash === '#signin') return 'signin';
  if (window.location.hash === '#dashboard') return 'dashboard';
  return 'landing';
}

function App() {
  const [page, setPage] = useState<ActivePage>(getPageFromHash);

  useEffect(() => {
    const handleHashChange = () => {
      setPage(getPageFromHash());
    };
    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, []);

  const navigateTo = (nextPage: ActivePage) => {
    window.location.hash =
      nextPage === 'signin'
        ? '#signin'
        : nextPage === 'dashboard'
          ? '#dashboard'
          : '';
    setPage(nextPage);
    window.scrollTo(0, 0);
  };

  if (page === 'signin') {
    return <SignInPage onBack={() => navigateTo('landing')} />;
  }

  if (page === 'dashboard') {
    return (
      <DashboardPage
        onNavigateHome={() => navigateTo('landing')}
        onLogout={() => navigateTo('landing')}
      />
    );
  }

  return (
    <LandingPage
      onNavigateSignIn={() => navigateTo('signin')}
      onNavigateDashboard={() => navigateTo('dashboard')}
    />
  );
}

export default App;
