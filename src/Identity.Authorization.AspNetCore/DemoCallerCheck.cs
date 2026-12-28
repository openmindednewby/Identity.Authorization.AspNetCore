using System.Security.Claims;
using Microsoft.Extensions.Options;

namespace Identity.Authorization.AspNetCore;

public sealed class DemoCallerCheck : IDemoCallerCheck
{
    private readonly IDemoTenantLookup _tenants;
    private readonly string _roleName;

    public DemoCallerCheck(IDemoTenantLookup tenants, IOptions<DemoCallerOptions> options)
    {
        ArgumentNullException.ThrowIfNull(tenants);
        ArgumentNullException.ThrowIfNull(options);
        _tenants = tenants;
        _roleName = options.Value.RoleName;
    }

    public bool IsDemoOrUnknown(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return !IsSignedIn(user) || HoldsDemoRole(user);
    }

    public async Task<bool> MayActOnTenantAsync(
        ClaimsPrincipal user,
        Guid? tenantId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);

        if (!IsSignedIn(user))
        {
            return false;
        }

        if (!HoldsDemoRole(user))
        {
            return true;
        }

        return tenantId is { } id && await _tenants.IsDemoAsync(id, cancellationToken) == true;
    }

    private static bool IsSignedIn(ClaimsPrincipal user) =>
        user.Identities.Any(identity => identity.IsAuthenticated);

    private bool HoldsDemoRole(ClaimsPrincipal user) =>
        user.Identities
            .SelectMany(identity => identity.FindAll(identity.RoleClaimType))
            .Any(claim => string.Equals(claim.Value, _roleName, StringComparison.OrdinalIgnoreCase));
}
