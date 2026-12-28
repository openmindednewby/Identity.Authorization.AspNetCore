using System.Security.Claims;

namespace Identity.Authorization.AspNetCore;

public interface IDemoCallerCheck
{
    /// <summary>True when the caller holds the demo role or is not signed in.</summary>
    bool IsDemoOrUnknown(ClaimsPrincipal user);

    /// <summary>False when the caller is not signed in, or is demo and the tenant is not known to be demo.</summary>
    Task<bool> MayActOnTenantAsync(ClaimsPrincipal user, Guid? tenantId, CancellationToken cancellationToken);
}
