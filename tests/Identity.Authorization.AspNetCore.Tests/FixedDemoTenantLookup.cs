namespace Identity.Authorization.AspNetCore.Tests;

internal sealed class FixedDemoTenantLookup : IDemoTenantLookup
{
    private readonly bool? _answer;

    public FixedDemoTenantLookup(bool? answer) => _answer = answer;

    public List<Guid> AskedTenants { get; } = [];

    public CancellationToken ReceivedToken { get; private set; }

    public Task<bool?> IsDemoAsync(Guid tenantId, CancellationToken cancellationToken)
    {
        AskedTenants.Add(tenantId);
        ReceivedToken = cancellationToken;
        return Task.FromResult(_answer);
    }
}
