import {
  Body,
  Controller,
  Get,
  Post,
  Req,
  Res,
  UseGuards,
} from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import type { Request, Response } from "express";
import { AuthService } from "./auth.service";
import { SigninDto } from "./dto/signin.dto";
import { SignupDto } from "./dto/signup.dto";
import { SessionAuthGuard, SessionRequest } from "./session-auth.guard";

@Controller("auth")
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly config: ConfigService,
  ) {}

  private cookieOptions() {
    return {
      httpOnly: true,
      secure: this.config.get("COOKIE_SECURE", "false") === "true",
      sameSite: "lax" as const,
      path: "/",
    };
  }

  private setSessionCookie(
    response: Response,
    token: string,
    expiresAt: Date,
  ) {
    const name = this.config.get("COOKIE_NAME", "vonicpay_session");
    response.cookie(name, token, {
      ...this.cookieOptions(),
      expires: expiresAt,
    });
  }

  @Post("signup")
  async signup(@Body() dto: SignupDto, @Res({ passthrough: true }) res: Response) {
    const result = await this.auth.signup(dto);
    this.setSessionCookie(res, result.token, result.expiresAt);
    return { user: result.user };
  }

  @Post("signin")
  async signin(@Body() dto: SigninDto, @Res({ passthrough: true }) res: Response) {
    const result = await this.auth.signin(dto);
    this.setSessionCookie(res, result.token, result.expiresAt);
    return { user: result.user };
  }

  @Post("signout")
  async signout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const name = this.config.get("COOKIE_NAME", "vonicpay_session");
    await this.auth.signout(req.cookies?.[name]);
    res.clearCookie(name, this.cookieOptions());
    return { success: true };
  }

  @UseGuards(SessionAuthGuard)
  @Get("me")
  me(@Req() req: SessionRequest) {
    return this.auth.getProfile(req.userId!);
  }
}
