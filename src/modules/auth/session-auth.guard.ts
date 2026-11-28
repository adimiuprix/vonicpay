import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { createHash } from "node:crypto";
import type { Request } from "express";
import { PrismaService } from "../../prisma/prisma.service";

export type SessionRequest = Request & { userId?: string };

@Injectable()
export class SessionAuthGuard implements CanActivate {
  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<SessionRequest>();
    const cookieName = this.config.get("COOKIE_NAME", "vonicpay_session");
    const token = request.cookies?.[cookieName] as string | undefined;

    if (!token) throw new UnauthorizedException("Authentication required");

    const tokenHash = createHash("sha256").update(token).digest("hex");
    const session = await this.prisma.dashboardSession.findUnique({
      where: { tokenHash },
      select: { userId: true, expiresAt: true, revokedAt: true },
    });

    if (
      !session ||
      session.revokedAt ||
      session.expiresAt.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException("Session expired");
    }

    request.userId = session.userId;
    return true;
  }
}
