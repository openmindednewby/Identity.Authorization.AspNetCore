using System.Security.Claims;

namespace Identity.Authorization.AspNetCore;

public interface IDemoCallerCheck
{
    /// <summary>True when the caller holds the demo role, is not signed in or has no role claim.</summary>
    bool IsDemoOrUnknown(ClaimsPrincipal user);

    /// <summary>False for an unknown caller, or a demo caller on a tenant not known to be demo.</summary>
    Task<bool> MayActOnTenantAsync(ClaimsPrincipal user, Guid? tenantId, CancellationToken cancellationToken);
}
