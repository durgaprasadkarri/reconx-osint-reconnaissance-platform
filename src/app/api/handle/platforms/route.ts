import { NextResponse } from "next/server";
import { HANDLE_SAFETY, platformCatalogue } from "@/lib/handle-check";

export const dynamic = "force-dynamic";

/** GET /api/handle/platforms — supported platforms, categories and detection reliability. */
export async function GET() {
  const data = platformCatalogue();
  const categories = [...new Set(data.map((p) => p.category))];
  return NextResponse.json({
    ok: true,
    data: {
      platforms: data,
      categories,
      total: data.length,
      reliableCount: data.filter((p) => p.reliable).length,
      safety: HANDLE_SAFETY,
    },
  });
}
