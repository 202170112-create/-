import { beforeEach, describe, expect, it } from "vitest";
import { createMockJwt } from "@/integrations/supabase/mock";
import { DEFAULT_HIRING_POLICY } from "@/lib/hiring-policy";
import {
  assignMemberRoleServer,
  createPublicCaptchaChallenge,
  deleteApplicationServer,
  getAdminUsersAndStatusServer,
  getAppAdminBootstrapDone,
  getAuthenticatedWorkspaceSnapshot,
  getPublicJobPosting,
  markNotificationReadServer,
  resetSecurityDbForTests,
  revertPolicyVersionServer,
  submitCandidateCvServer,
  submitPublicApplicationServer,
  updateCompanyHandbookServer,
  updateCompanyHiringPolicyServer,
  updateUserRoleByIdServer,
  verifyAndReadPrivateResume,
  verifyBearerRequestUser,
  verifyPublicCaptchaChallenge,
  type AuthenticatedIdentity,
} from "@/lib/security-store.server";
import { POLICY_EDIT_DENIED_MESSAGE } from "@/lib/workspace-auth";

const OWNER: AuthenticatedIdentity = {
  userId: "google-owner-1",
  email: "ebraheemadel@gmail.com",
  fullName: "إبراهيم عادل",
  avatarUrl: null,
};

const APPROVED_HR: AuthenticatedIdentity = {
  userId: "google-hr-approved",
  email: "mohammedf@gmail.com",
  fullName: "محمد الموارد البشرية",
  avatarUrl: null,
};

const VISITOR: AuthenticatedIdentity = {
  userId: "google-visitor-2",
  email: "visitor.outside@gmail.com",
  fullName: "زائر خارجي",
  avatarUrl: null,
};

const HIRING_MGR: AuthenticatedIdentity = {
  userId: "google-hm-3",
  email: "hm@nukhba.sa",
  fullName: "سلمان مدير التوظيف",
  avatarUrl: null,
};

const SECOND_CANDIDATE: AuthenticatedIdentity = {
  userId: "google-cand-2",
  email: "applicant2@gmail.com",
  fullName: "سارة المتقدمة",
  avatarUrl: null,
};

function solveArabicMathQuestion(question: string): string {
  const normalized = question
    .replace(/[٠-٩]/g, (d) => String("٠١٢٣٤٥٦٧٨٩".indexOf(d)))
    .replace(/[۰-۹]/g, (d) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d)));
  const match = normalized.match(/(\d+)\s*\+\s*(\d+)/);
  if (!match) throw new Error(`Unexpected captcha question: ${question}`);
  return String(Number(match[1]) + Number(match[2]));
}

describe("Nukhba authentication, email-based RBAC, candidate portal isolation, and company ownership", () => {
  beforeEach(() => {
    resetSecurityDbForTests();
  });

  it("rejects unauthenticated Bearer requests and validates valid tokens", async () => {
    await expect(
      verifyBearerRequestUser(
        new Request("http://localhost/api/onboarding-chat", { method: "POST" }),
      ),
    ).rejects.toThrow("Unauthorized");

    await expect(
      verifyBearerRequestUser(
        new Request("http://localhost/api/onboarding-chat", {
          method: "POST",
          headers: { Authorization: "Bearer invalid-token" },
        }),
      ),
    ).rejects.toThrow("Unauthorized");

    const jwt = createMockJwt({
      sub: OWNER.userId,
      email: OWNER.email,
      fullName: OWNER.fullName,
    });
    const verified = await verifyBearerRequestUser(
      new Request("http://localhost/api/onboarding-chat", {
        method: "POST",
        headers: { Authorization: `Bearer ${jwt}` },
      }),
    );
    expect(verified.userId).toBe(OWNER.userId);
    expect(verified.email).toBe(OWNER.email);
  });

  it("disables mock Supabase auth and mock tokens in production or when Supabase keys exist", async () => {
    const mockMod = await import("@/integrations/supabase/mock");
    const devJwt = mockMod.createMockJwt({ sub: "dev-user", email: "dev@nukhba.local" });
    expect(mockMod.isLocalDevMockEnabled()).toBe(true);
    expect(mockMod.parseMockJwt(devJwt)?.sub).toBe("dev-user");

    const prevNodeEnv = process.env["NODE_ENV"];
    const prevUrl = process.env["SUPABASE_URL"];
    const prevKey = process.env["SUPABASE_PUBLISHABLE_KEY"];

    try {
      process.env["NODE_ENV"] = "production";
      expect(mockMod.isLocalDevMockEnabled()).toBe(false);
      expect(mockMod.parseMockJwt(devJwt)).toBeNull();
      expect(() => mockMod.createMockJwt({ sub: "prod-user" })).toThrow();
      expect(() => mockMod.createMockBrowserSupabaseClient()).toThrow();
      expect(() => mockMod.createMockServerSupabaseClient("prod-user")).toThrow();
      await expect(
        verifyBearerRequestUser(
          new Request("http://localhost/api/onboarding-chat", {
            method: "POST",
            headers: { Authorization: `Bearer ${devJwt}` },
          }),
        ),
      ).rejects.toThrow("Unauthorized");

      process.env["NODE_ENV"] = "development";
      process.env["SUPABASE_URL"] = "https://example.supabase.co";
      process.env["SUPABASE_PUBLISHABLE_KEY"] = "sb_publishable_test_key";
      expect(mockMod.isLocalDevMockEnabled()).toBe(false);
      expect(mockMod.parseMockJwt(devJwt)).toBeNull();
      expect(() => mockMod.createMockJwt({ sub: "dev-with-keys" })).toThrow();
    } finally {
      process.env["NODE_ENV"] = prevNodeEnv;
      if (prevUrl === undefined) delete process.env["SUPABASE_URL"];
      else process.env["SUPABASE_URL"] = prevUrl;
      if (prevKey === undefined) delete process.env["SUPABASE_PUBLISHABLE_KEY"];
      else process.env["SUPABASE_PUBLISHABLE_KEY"] = prevKey;
    }
  });

  it("grants system_admin and hr_admin exclusively to approved emails and classifies everyone else as candidate", async () => {
    // Even if an outside user logs in BEFORE the owner, they never bootstrap as admin
    const earlyVisitorSnap = await getAuthenticatedWorkspaceSnapshot(VISITOR);
    expect(earlyVisitorSnap.hasCompanyMembership).toBe(false);
    expect(earlyVisitorSnap.hasAssignedRole).toBe(false);
    expect(earlyVisitorSnap.roles).toEqual([]);
    expect(earlyVisitorSnap.role).toBe("candidate");
    expect(earlyVisitorSnap.activeCompany).toBeNull();
    expect(earlyVisitorSnap.companies).toHaveLength(0);
    expect(earlyVisitorSnap.applications).toHaveLength(0);
    expect(earlyVisitorSnap.notifications).toHaveLength(0);
    expect(earlyVisitorSnap.auditLogs).toHaveLength(0);

    // Approved Company Manager email receives system_admin
    const ownerSnap = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerSnap.hasCompanyMembership).toBe(true);
    expect(ownerSnap.hasAssignedRole).toBe(true);
    expect(ownerSnap.role).toBe("system_admin");
    expect(ownerSnap.activeCompany?.id).toBe("comp-nukhba");
    expect(ownerSnap.companies.length).toBeGreaterThanOrEqual(1);

    // Approved HR email receives hr_admin
    const hrSnap = await getAuthenticatedWorkspaceSnapshot(APPROVED_HR);
    expect(hrSnap.hasCompanyMembership).toBe(true);
    expect(hrSnap.hasAssignedRole).toBe(true);
    expect(hrSnap.role).toBe("hr_admin");
    expect(hrSnap.activeCompany?.id).toBe("comp-nukhba");

    // Candidate cannot edit company policies or handbook
    expect(() =>
      updateCompanyHandbookServer({
        identity: VISITOR,
        companyId: "comp-nukhba",
        handbook: "محاولة تعديل غير مصرح بها",
      }),
    ).toThrow();
  });

  it("allows system_admin to add new HR emails via company admin or /admin and blocks non-admins", async () => {
    expect(getAppAdminBootstrapDone()).toBe(false);

    const firstSnap = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(firstSnap.roles).toEqual(["system_admin"]);
    expect(firstSnap.hasAssignedRole).toBe(true);
    expect(firstSnap.adminBootstrapDone).toBe(true);
    expect(getAppAdminBootstrapDone()).toBe(true);

    // Any arbitrary email logs in as candidate only
    const newColleague: AuthenticatedIdentity = {
      userId: "google-second-user",
      email: "colleague@company.com",
      fullName: "موظف جديد",
      avatarUrl: null,
    };
    const colleagueSnap = await getAuthenticatedWorkspaceSnapshot(newColleague);
    expect(colleagueSnap.hasAssignedRole).toBe(false);
    expect(colleagueSnap.roles).toEqual([]);
    expect(colleagueSnap.role).toBe("candidate");
    expect(colleagueSnap.hasCompanyMembership).toBe(false);

    // Candidate cannot open /admin endpoints or escalate roles
    await expect(getAdminUsersAndStatusServer(newColleague)).rejects.toThrow();
    await expect(
      updateUserRoleByIdServer({
        identity: newColleague,
        targetUserId: newColleague.userId,
        targetRole: "system_admin",
      }),
    ).rejects.toThrow();

    // Approved HR cannot promote/manage company member roles (only system_admin can)
    await getAuthenticatedWorkspaceSnapshot(APPROVED_HR);
    expect(() =>
      assignMemberRoleServer({
        identity: APPROVED_HR,
        companyId: "comp-nukhba",
        targetEmail: "another@company.com",
        targetRole: "hr_admin",
      }),
    ).toThrow();

    // Manager adds pending HR email before login
    const invitedHrEmail = "invited.hr@company.com";
    const pendingInvite = assignMemberRoleServer({
      identity: OWNER,
      companyId: "comp-nukhba",
      targetEmail: invitedHrEmail,
      targetRole: "hr_admin",
    });
    expect(pendingInvite.status).toBe("pending");

    const invitedSnap = await getAuthenticatedWorkspaceSnapshot({
      userId: "google-invited-hr",
      email: invitedHrEmail,
      fullName: "موظفة موارد بشرية مدعوة",
      avatarUrl: null,
    });
    expect(invitedSnap.hasAssignedRole).toBe(true);
    expect(invitedSnap.role).toBe("hr_admin");
    expect(invitedSnap.hasCompanyMembership).toBe(true);

    // Manager can also grant hr_admin to an already logged-in user via /admin
    const adminData = await getAdminUsersAndStatusServer(OWNER);
    expect(adminData.systemStatus.userId).toBe(OWNER.userId);
    expect(
      adminData.users.some((u) => u.userId === newColleague.userId && u.primaryRole === null),
    ).toBe(true);

    const updatedColleague = await updateUserRoleByIdServer({
      identity: OWNER,
      targetUserId: newColleague.userId,
      targetRole: "hr_admin",
      companyId: "comp-nukhba",
    });
    expect(updatedColleague.roles).toEqual(["hr_admin"]);

    const colleagueAfterGrant = await getAuthenticatedWorkspaceSnapshot(newColleague);
    expect(colleagueAfterGrant.hasAssignedRole).toBe(true);
    expect(colleagueAfterGrant.roles).toEqual(["hr_admin"]);
    expect(colleagueAfterGrant.hasCompanyMembership).toBe(true);
  });

  it("saves candidate CV directly to company database for manager & HR while isolating other candidates", async () => {
    const ownerSnapInitial = await getAuthenticatedWorkspaceSnapshot(OWNER);
    const targetJobId = ownerSnapInitial.activeCompany!.jobTemplates[0]!.id;

    // Candidate logs in and sees job options but zero company applications
    const candSnap = await getAuthenticatedWorkspaceSnapshot(VISITOR);
    expect(candSnap.role).toBe("candidate");
    expect(candSnap.candidatePortalJobs?.length).toBeGreaterThanOrEqual(1);
    expect(candSnap.myApplications).toHaveLength(0);
    expect(candSnap.applications).toHaveLength(0);

    const cvBytes = new TextEncoder().encode("سيرة ذاتية لمتقدم — مطور React و TypeScript");
    const submitted = await submitCandidateCvServer({
      identity: VISITOR,
      jobId: targetJobId,
      applicantName: "خالد المتقدم",
      applicantPhone: "+966501112233",
      coverNote: "خبرة 5 سنوات في تطوير الواجهات",
      cvText: "خالد المتقدم — مهندس برمجيات خبرة 5 سنوات في React و TypeScript.",
      fileName: "khaled-cv.txt",
      mimeType: "text/plain",
      fileBytes: cvBytes,
    });
    expect(submitted.referenceNumber).toMatch(/^NKH-/);
    expect(submitted.companyName).toBe(ownerSnapInitial.activeCompany!.profile.companyName);

    // Candidate sees ONLY their own submission in myApplications and zero company applications
    const candAfterSubmit = await getAuthenticatedWorkspaceSnapshot(VISITOR);
    expect(candAfterSubmit.myApplications).toHaveLength(1);
    expect(candAfterSubmit.myApplications![0]!.referenceNumber).toBe(submitted.referenceNumber);
    expect(candAfterSubmit.applications).toHaveLength(0);

    // Another candidate sees zero applications (cannot view VISITOR's CV)
    const secondCandSnap = await getAuthenticatedWorkspaceSnapshot(SECOND_CANDIDATE);
    expect(secondCandSnap.myApplications).toHaveLength(0);
    expect(secondCandSnap.applications).toHaveLength(0);

    // Manager and HR both immediately see the uploaded CV in company records
    const ownerSnapAfter = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerSnapAfter.applications).toHaveLength(1);
    expect(ownerSnapAfter.applications[0]!.applicantName).toBe("خالد المتقدم");
    expect(ownerSnapAfter.applications[0]!.applicantEmail).toBe(VISITOR.email);
    expect(ownerSnapAfter.unreadCount).toBe(1);

    const hrSnapAfter = await getAuthenticatedWorkspaceSnapshot(APPROVED_HR);
    expect(hrSnapAfter.applications).toHaveLength(1);
    expect(hrSnapAfter.applications[0]!.referenceNumber).toBe(submitted.referenceNumber);

    const tokenMatch = hrSnapAfter.applications[0]!.signedResumeUrl.match(/token=([^&]+)/);
    expect(tokenMatch?.[1]).toBeTruthy();
    const token = decodeURIComponent(tokenMatch![1]!);

    // Candidate cannot download company resume file via signed URL
    expect(() => verifyAndReadPrivateResume({ token, requesterIdentity: VISITOR })).toThrow();

    // HR can download the resume file
    const downloadedByHr = verifyAndReadPrivateResume({ token, requesterIdentity: APPROVED_HR });
    expect(downloadedByHr.fileName).toBe("khaled-cv.txt");
    expect(new TextDecoder().decode(downloadedByHr.bytes)).toContain("سيرة ذاتية");
  });

  it("restricts policy & handbook edits to hr_admin/system_admin and records/reverts policy_versions", async () => {
    await getAuthenticatedWorkspaceSnapshot(OWNER);
    assignMemberRoleServer({
      identity: OWNER,
      companyId: "comp-nukhba",
      targetEmail: HIRING_MGR.email,
      targetRole: "hiring_manager",
    });

    const hmSnap = await getAuthenticatedWorkspaceSnapshot(HIRING_MGR);
    expect(hmSnap.role).toBe("hiring_manager");
    expect(hmSnap.hasCompanyMembership).toBe(true);

    const hrSnap = await getAuthenticatedWorkspaceSnapshot(APPROVED_HR);
    expect(hrSnap.role).toBe("hr_admin");
    expect(hrSnap.hasCompanyMembership).toBe(true);

    // Hiring manager cannot edit handbook or hiring policies
    expect(() =>
      updateCompanyHandbookServer({
        identity: HIRING_MGR,
        companyId: "comp-nukhba",
        handbook: "تعديل مرفوض من مدير التوظيف",
      }),
    ).toThrow(POLICY_EDIT_DENIED_MESSAGE);

    expect(() =>
      updateCompanyHiringPolicyServer({
        identity: HIRING_MGR,
        companyId: "comp-nukhba",
        hiringPolicy: { ...DEFAULT_HIRING_POLICY, minYearsExperience: 10 },
      }),
    ).toThrow(POLICY_EDIT_DENIED_MESSAGE);

    // HR admin can edit handbook and create a tracked policy version
    const originalHandbook = hmSnap.activeCompany!.handbook;
    const edited = updateCompanyHandbookServer({
      identity: APPROVED_HR,
      companyId: "comp-nukhba",
      handbook: `${originalHandbook}\n\nالقسم 6: قاعدة إضافية من HR`,
      summary: "إضافة قاعدة الموارد البشرية",
    });
    expect(edited.version.changedByEmail).toBe(APPROVED_HR.email);
    expect(edited.version.previousContent).toBe(originalHandbook);

    // Hiring manager still cannot revert policy versions
    expect(() =>
      revertPolicyVersionServer({
        identity: HIRING_MGR,
        companyId: "comp-nukhba",
        versionId: edited.version.id,
      }),
    ).toThrow(POLICY_EDIT_DENIED_MESSAGE);

    // Owner/system_admin can revert back to previous content
    const reverted = revertPolicyVersionServer({
      identity: OWNER,
      companyId: "comp-nukhba",
      versionId: edited.version.id,
    });
    expect(reverted.handbook).toBe(originalHandbook);

    const ownerAfter = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerAfter.policyVersions.length).toBe(2);
    expect(ownerAfter.auditLogs.some((l) => l.action === "revert")).toBe(true);
  });

  it("handles per-job public applications with CAPTCHA, rate limiting, private signed URLs, owner notifications, and deletion", async () => {
    const ownerInitial = await getAuthenticatedWorkspaceSnapshot(OWNER);
    const firstJobId = ownerInitial.activeCompany!.jobTemplates[0]!.id;
    const posting = getPublicJobPosting(firstJobId);
    expect(posting).not.toBeNull();
    expect(posting!.jobId).toBe(firstJobId);

    // Bad CAPTCHA answer fails
    const badChallenge = createPublicCaptchaChallenge();
    const badCheck = verifyPublicCaptchaChallenge(badChallenge.token, "999");
    expect(badCheck.ok).toBe(false);

    // Valid CAPTCHA passes and submits application into the job's company
    const goodChallenge = createPublicCaptchaChallenge();
    const answer = solveArabicMathQuestion(goodChallenge.question);
    const cvBytes = new TextEncoder().encode("سيرة ذاتية لمرشح محاسبة خبرة ٦ سنوات في SAP");

    const submitted = await submitPublicApplicationServer({
      jobId: firstJobId,
      applicantName: "أحمد السبيعي",
      applicantEmail: "ahmed@applicant.com",
      applicantPhone: "+966501234567",
      coverNote: "خبرة 6 سنوات",
      cvText: "أحمد السبيعي — محاسب مالي بخبرة 6 سنوات في نظام SAP ومعايير IFRS.",
      fileName: "ahmed-cv.txt",
      mimeType: "text/plain",
      fileBytes: cvBytes,
      clientKey: "test-ip-1",
      captchaToken: goodChallenge.token,
      captchaAnswer: answer,
    });
    expect(submitted.referenceNumber).toMatch(/^NKH-/);

    // Replaying the same CAPTCHA token must fail
    const replayChallenge = createPublicCaptchaChallenge();
    const replayAns = solveArabicMathQuestion(replayChallenge.question);
    expect(verifyPublicCaptchaChallenge(replayChallenge.token, replayAns).ok).toBe(true);
    expect(verifyPublicCaptchaChallenge(replayChallenge.token, replayAns).ok).toBe(false);

    // Owner sees the notification & signed resume URL; outside visitor sees nothing
    const ownerSnap = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerSnap.unreadCount).toBe(1);
    expect(ownerSnap.applications).toHaveLength(1);
    const app = ownerSnap.applications[0]!;
    expect(app.companyId).toBe("comp-nukhba");
    expect(app.referenceNumber).toBe(submitted.referenceNumber);

    const tokenMatch = app.signedResumeUrl.match(/token=([^&]+)/);
    expect(tokenMatch?.[1]).toBeTruthy();
    const token = decodeURIComponent(tokenMatch![1]!);

    // Outside visitor cannot read the private signed resume URL
    await getAuthenticatedWorkspaceSnapshot(VISITOR);
    expect(() => verifyAndReadPrivateResume({ token, requesterIdentity: VISITOR })).toThrow();

    // Tampered token fails
    expect(() =>
      verifyAndReadPrivateResume({ token: `${token}tamper`, requesterIdentity: OWNER }),
    ).toThrow();

    // Owner reads the private signed resume URL and logs a 'view' audit event
    const downloaded = verifyAndReadPrivateResume({ token, requesterIdentity: OWNER });
    expect(downloaded.fileName).toBe("ahmed-cv.txt");
    expect(new TextDecoder().decode(downloaded.bytes)).toContain("سيرة ذاتية");

    const ownerAfterView = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerAfterView.auditLogs.some((a) => a.action === "upload")).toBe(true);
    expect(ownerAfterView.auditLogs.some((a) => a.action === "view")).toBe(true);

    // Mark notification read
    markNotificationReadServer({
      identity: OWNER,
      companyId: "comp-nukhba",
      notificationId: ownerAfterView.notifications[0]!.id,
    });
    const ownerAfterRead = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerAfterRead.unreadCount).toBe(0);

    // Delete application & verify audit log records deletion
    deleteApplicationServer({
      identity: OWNER,
      companyId: "comp-nukhba",
      applicationId: app.id,
    });
    const ownerAfterDelete = await getAuthenticatedWorkspaceSnapshot(OWNER);
    expect(ownerAfterDelete.applications).toHaveLength(0);
    expect(ownerAfterDelete.auditLogs.some((a) => a.action === "delete")).toBe(true);

    // Rate limit blocks excessive submissions from same client IP
    for (let i = 0; i < 4; i++) {
      const ch = createPublicCaptchaChallenge();
      await submitPublicApplicationServer({
        jobId: firstJobId,
        applicantName: `متقدم ${i}`,
        applicantEmail: `app${i}@example.com`,
        applicantPhone: "",
        coverNote: "",
        cvText: "خبرة محاسبية متكاملة في الإقفال الشهري وإعداد القوائم المالية.",
        fileName: "cv.txt",
        mimeType: "text/plain",
        fileBytes: cvBytes,
        clientKey: "test-ip-1",
        captchaToken: ch.token,
        captchaAnswer: solveArabicMathQuestion(ch.question),
      });
    }
    const ch6 = createPublicCaptchaChallenge();
    await expect(
      submitPublicApplicationServer({
        jobId: firstJobId,
        applicantName: "متقدم مكرر",
        applicantEmail: "spam@example.com",
        applicantPhone: "",
        coverNote: "",
        cvText: "نص سيرة تجريبي للتحقق من حد المعدل",
        fileName: "cv.txt",
        mimeType: "text/plain",
        fileBytes: cvBytes,
        clientKey: "test-ip-1",
        captchaToken: ch6.token,
        captchaAnswer: solveArabicMathQuestion(ch6.question),
      }),
    ).rejects.toThrow("تم تجاوز الحد المسموح");
  });
});
