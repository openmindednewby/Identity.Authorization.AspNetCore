namespace Identity.Authorization.AspNetCore;

public interface IDemoTenantLookup
{
    /// <summary>True when the tenant is marked demo, false when it is not, null when the product cannot tell.</summary>
    Task<bool?> IsDemoAsync(Guid tenantId, CancellationToken cancellationToken);
}
