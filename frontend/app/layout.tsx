import "./globals.css";

export const metadata = {
  title: "Web Text Transfer",
  description: "Real-time shared text box"
};

export default function RootLayout({
  children
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-800">{children}</body>
    </html>
  );
}
