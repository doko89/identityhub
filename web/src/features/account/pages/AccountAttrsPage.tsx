import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getOwnAttrs, setOwnAttrs, type OwnAttrDef } from "@/features/account/api";
import { attrsToDrafts, draftsToBody, type AttrDrafts } from "@/features/admin/api";
import { UserAttrFields } from "@/features/admin/components/UserAttrFields";
import { ApiError } from "@/shared/api/client";
import { Alert, AlertDescription } from "@/shared/ui/alert";
import { Button } from "@/shared/ui/button";
import { Card, CardContent, CardDescription, CardHeader } from "@/shared/ui/card";
import { Separator } from "@/shared/ui/separator";
import { Skeleton } from "@/shared/ui/skeleton";

// Self-service custom attributes: the user sees the keys their admin
// marked visible and may edit the ones marked editable. Read-only keys
// render as plain text; hidden keys never appear here (they still ride
// LDAP, OIDC and SAML for downstream apps).
export function AccountAttrsPage() {
  const [defs, setDefs] = useState<OwnAttrDef[] | null>(null);
  const [drafts, setDrafts] = useState<AttrDrafts>({});
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [savedTick, setSavedTick] = useState(0);

  useEffect(() => {
    (async () => {
      try {
        const res = await getOwnAttrs();
        setDefs(res.defs);
        setDrafts(attrsToDrafts(res.defs, res.attrs));
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          window.location.href = "/login?next=/account/attributes";
          return;
        }
        setNotice(err instanceof ApiError ? stripPrefix(err.message) : "Cannot reach the server. Try again.");
      }
    })();
  }, []);

  async function save() {
    if (defs === null) return;
    setBusy(true);
    setNotice(null);
    try {
      // Only editable keys go out; read-only values stay untouched.
      const { attrs } = await setOwnAttrs(draftsToBody(defs.filter((d) => d.user_editable), drafts));
      setDrafts(attrsToDrafts(defs, attrs));
      setSavedTick((t) => t + 1);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        window.location.href = "/login?next=/account/attributes";
        return;
      }
      setNotice(err instanceof ApiError ? stripPrefix(err.message) : "Cannot reach the server. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const editable = defs?.filter((d) => d.user_editable) ?? [];
  const readonly = defs?.filter((d) => !d.user_editable) ?? [];

  return (
    <main className="mx-auto w-full max-w-xl px-4 py-6">
      <p className="text-sm">
        <Link to="/account" className="text-primary hover:underline">
          ← Back to account
        </Link>
      </p>
      <Card className="mt-4">
        <CardHeader>
          <h1 className="text-xl leading-none font-semibold">My attributes</h1>
          <CardDescription>Profile details shared by your administrator.</CardDescription>
        </CardHeader>
        <CardContent>
          {notice !== null && (
            <Alert variant="destructive" className="mb-4">
              <AlertDescription>{notice}</AlertDescription>
            </Alert>
          )}
          {defs === null && notice === null && (
            <div className="flex flex-col gap-2" aria-label="Loading attributes">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          )}
          {defs !== null && defs.length === 0 && (
            <p className="text-sm text-muted-foreground">
              Your administrator has not shared any attributes with you yet.
            </p>
          )}
          {defs !== null && defs.length > 0 && (
            <div className="flex flex-col gap-4">
              {readonly.length > 0 && (
                <dl className="m-0 flex flex-col gap-2 text-sm">
                  {readonly.map((d) => (
                    <div key={d.key} className="flex gap-2">
                      <dt className="shrink-0 font-mono text-[13px] text-muted-foreground">{d.key}</dt>
                      <dd className="m-0 ml-auto text-right whitespace-pre-line">
                        {drafts[d.key] === "" || drafts[d.key] === undefined ? "—" : drafts[d.key]}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
              {readonly.length > 0 && editable.length > 0 && <Separator />}
              {editable.length > 0 && (
                <div>
                  <UserAttrFields
                    defs={editable}
                    drafts={drafts}
                    onChange={setDrafts}
                    idPrefix="own-attr-"
                  />
                  <div className="mt-4 flex items-center gap-3">
                    <Button type="button" onClick={() => void save()} disabled={busy}>
                      {busy ? "Saving…" : "Save"}
                    </Button>
                    {savedTick > 0 && (
                      <span key={savedTick} className="text-sm text-muted-foreground">
                        Saved.
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </main>
  );
}

function stripPrefix(message: string): string {
  // ApiError prefixes "API <status>: "; the alert shows the message only.
  const i = message.indexOf(": ");
  return i >= 0 ? message.slice(i + 2) : message;
}
