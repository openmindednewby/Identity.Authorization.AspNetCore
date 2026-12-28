# Identity.Authorization.AspNetCore

ASP.NET Core wiring for the `Identity.Abstractions` permission model.

```bash
dotnet add package Identity.Authorization.AspNetCore
```

## Use

```csharp
var map = new PermissionMap(
    new[] { "deals.read", "funds.issue" },
    new Dictionary<string, IReadOnlyCollection<string>>
    {
        ["viewer"] = new[] { "deals.read" },
        ["finance-operator"] = new[] { "deals.read", "funds.issue" },
    });

builder.Services.AddPermissionAuthorization(map);
builder.Services.AddScoped<IBlockedPrincipalCheck, MyTenantBlockCheck>();
```

An endpoint requires `PermissionPolicy.For("funds.issue")` (`perm:funds.issue`). That policy is: signed in, not blocked (every registered `IBlockedPrincipalCheck`, given `HttpContext.RequestAborted`), and a role claim whose role grants the permission. All checks are authorization handlers, so they run before model binding.

- `RequireNotBlocked()` adds the not-blocked check to any policy, such as the default policy.
- `AddPermissionAuthorization` replaces only the default `IAuthorizationPolicyProvider`; any other provider already registered throws.
- At host start, before traffic, `PermissionAuthorizationStartupCheck` throws when the policy provider was replaced later or an endpoint requires a `perm:` name the map does not declare.

## Demo callers

For a product with a shared public demo login: a caller holding the demo role may act only on tenants the product marks demo.

```csharp
builder.Services.AddDemoCallerCheck<MyDemoTenantLookup>(options => options.RoleName = "demo");

if (!await demoCallers.MayActOnTenantAsync(user, targetTenantId, cancellationToken))
{
    return Results.Forbid();
}
```

- The product implements `IDemoTenantLookup`: true, false, or null when it cannot tell. For a demo caller, false, null and a missing tenant id are refused. A caller who is not signed in, or has no readable role claim, is always refused. An exception from the lookup is not caught.
- True means only that the demo limit does not apply; the product's own permission checks still run.
- `RequireNotDemoCaller()` on a policy refuses demo callers whatever the tenant, for routes such as changing a password.
- `IsDemoOrUnknown(user)` tells the product to mark new records demo or to send no mail.
- Roles are read on every identity from its `RoleClaimType`, `ClaimTypes.Role`, `role` and `roles`, ignoring case.
- The host does not start with a blank role name or one with outer spaces. Registering again with another lookup or role name throws. Registering your own `IDemoTenantLookup` afterwards, or your own `IDemoCallerCheck` at any point, replaces the default without an error, as usual in .NET.

## Publish

```powershell
.\publish.ps1 -Bump minor
```
