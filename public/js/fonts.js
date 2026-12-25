// A stylesheet of another server in the HTML keeps the page empty until that server answers. This one does not.
const link = document.createElement('link');
link.rel = 'stylesheet';
link.href = 'https://fonts.googleapis.com/css2?family=Calistoga&family=JetBrains+Mono:wght@400;500;600&family=Noto+Sans+Devanagari:wght@400;500;600;700&family=Noto+Serif+Devanagari:wght@500;600&family=Public+Sans:wght@400;500;600&display=swap';
document.head.append(link);
