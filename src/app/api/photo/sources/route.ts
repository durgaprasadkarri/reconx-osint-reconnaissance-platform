import { NextResponse } from "next/server";
import { PHOTO_SAFETY, photoSourceCatalogue } from "@/lib/photo-search";

export const dynamic = "force-dynamic";

/** GET /api/photo/sources — supported platforms that expose a public profile image. */
export async function GET() {
  const data = photoSourceCatalogue();
  return NextResponse.json({
    ok: true,
    data: {
      sources: data,
      categories: [...new Set(data.map((s) => s.category))],
      total: data.length,
      reliableCount: data.filter((s) => !s.bestEffort).length,
      safety: PHOTO_SAFETY,
    },
  });
}
