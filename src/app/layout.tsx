import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import Sidebar from "@/components/Sidebar";
import OperatorBar from "@/components/OperatorBar";

export const metadata: Metadata = {
  title: "ReconX — Advanced OSINT Reconnaissance Platform",
  description: "Collect, analyze, and visualize publicly available information using defensive OSINT techniques.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link
          rel="stylesheet"
          href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css"
        />
      </head>
      <body>
        <div className="rx-shell">
          <Sidebar />
          <main className="rx-main">
            <OperatorBar />
            {children}
          </main>
        </div>
      </body>
    </html>
  );
}
