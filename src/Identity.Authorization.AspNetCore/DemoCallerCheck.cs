using System.Security.Claims;
using Microsoft.Extensions.Options;

namespace Identity.Authorization.AspNetCore;

public sealed class DemoCallerCheck : IDemoCallerCheck
{
    private static readonly string[] CommonRoleClaimTypes = [ClaimTypes.Role, "role", "roles"];

    private readonly IDemoTenantLookup _tenants;
    private readonly string _roleName;

    public DemoCallerCheck(IDemoTenantLookup tenants, IOptions<DemoCallerOptions> options)
    {
        ArgumentNullException.ThrowIfNull(tenants);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Value.HasUsableRoleName)
        {
            throw new ArgumentException(DemoCallerOptions.RoleNameRule, nameof(options));
        }

        _tenants = tenants;
        _roleName = options.Value.RoleName;
    }

    public bool IsDemoOrUnknown(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var roles = ReadRoles(user);
        return IsUnknown(user, roles) || HoldsDemoRole(roles);
    }

    public async Task<bool> MayActOnTenantAsync(
        ClaimsPrincipal user,
        Guid? tenantId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);

        var roles = ReadRoles(user);
        if (IsUnknown(user, roles))
        {
            return false;
        }

        if (!HoldsDemoRole(roles))
        {
            return true;
        }

        return tenantId is { } id && await _tenants.IsDemoAsync(id, cancellationToken) == true;
    }

    private static List<string> ReadRoles(ClaimsPrincipal user) =>
        user.Identities
            .SelectMany(identity => identity.Claims.Where(claim => IsRoleClaim(identity, claim)))
            .Select(claim => claim.Value)
            .Where(role => !string.IsNullOrWhiteSpace(role))
            .ToList();

    private static bool IsRoleClaim(ClaimsIdentity identity, Claim claim) =>
        CommonRoleClaimTypes
            .Append(identity.RoleClaimType)
            .Contains(claim.Type, StringComparer.OrdinalIgnoreCase);

    private static bool IsUnknown(ClaimsPrincipal user, List<string> roles) =>
        roles.Count == 0 || !user.Identities.Any(identity => identity.IsAuthenticated);

    private bool HoldsDemoRole(List<string> roles) => roles.Contains(_roleName, StringComparer.OrdinalIgnoreCase);
}
