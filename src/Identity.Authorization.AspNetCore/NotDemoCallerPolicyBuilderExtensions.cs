using Microsoft.AspNetCore.Authorization;

namespace Identity.Authorization.AspNetCore;

public static class NotDemoCallerPolicyBuilderExtensions
{
    /// <summary>Refuses demo callers, and callers not signed in or without a role claim, whatever the tenant.</summary>
    public static AuthorizationPolicyBuilder RequireNotDemoCaller(this AuthorizationPolicyBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddRequirements(new NotDemoCallerRequirement());
    }
}
