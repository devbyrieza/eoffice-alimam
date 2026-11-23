import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { DASHBOARD_ROUTES, ROLE_LABELS, UserRole } from "@/lib/access-control";

export async function POST(request: NextRequest) {
  try {
    const body = await request.json().catch(() => ({}));
    let { profile_id, chosen_role } = body;

    // Resilient fallback: jika profile_id tidak dikirim dari UI, ambil dari cookie app_session
    const sessionCookie = request.cookies.get("app_session");
    let existingSession: Record<string, any> = {};
    if (sessionCookie) {
      try {
        existingSession = JSON.parse(sessionCookie.value);
        if (!profile_id && existingSession.id) {
          profile_id = existingSession.id;
        }
      } catch {}
    }

    if (!profile_id || !chosen_role) {
      return NextResponse.json(
        { error: "profile_id dan chosen_role wajib diisi" },
        { status: 400 },
      );
    }

    // Fetch profile
    const profile = (await prisma.profile.findUnique({
      where: { id: profile_id } })) as any;

    if (!profile) {
      return NextResponse.json(
        { error: "Profil tidak ditemukan" },
        { status: 404 },
      );
    }

    // Validate chosen_role is one of the allowed roles for this profile (case-insensitive)
    const allowedRoles = [profile.role, ...(profile.secondary_roles || [])].map((r: string) => r.toLowerCase());
    if (!allowedRoles.includes(chosen_role.toLowerCase())) {
      return NextResponse.json(
        { error: "Role tidak valid untuk akun ini" },
        { status: 403 },
      );
    }

    // Determine redirect based on chosen role using centralized config
    const role = chosen_role as UserRole;
    const redirectTo = DASHBOARD_ROUTES[role] || "/dashboard";

    // Set session cookie with chosen role
    const response = NextResponse.json({
      success: true,
      role: chosen_role,
      redirectTo });

    response.cookies.set(
      "app_session",
      JSON.stringify({
        ...existingSession,
        role: chosen_role,
        id: profile.id,
        full_name: profile.full_name }),
      {
        path: "/",
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        domain: process.env.NEXT_PUBLIC_COOKIE_DOMAIN || undefined,
        maxAge: 60 * 60 * 24 * 90,
        expires: new Date(Date.now() + 60 * 60 * 24 * 90 * 1000), // 90 Days Persistent Session
      },
    );

    return response;
  } catch (error: any) {
    console.error("Select role error:", error);
    return NextResponse.json({ error: "Terjadi kesalahan" }, { status: 500 });
  }
}
