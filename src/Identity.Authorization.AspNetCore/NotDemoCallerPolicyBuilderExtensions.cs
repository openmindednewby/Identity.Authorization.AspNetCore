using Microsoft.AspNetCore.Authorization;

namespace Identity.Authorization.AspNetCore;

public static class NotDemoCallerPolicyBuilderExtensions
{
    /// <summary>Refuses demo callers and callers who are not signed in, whatever tenant they act on.</summary>
    public static AuthorizationPolicyBuilder RequireNotDemoCaller(this AuthorizationPolicyBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddRequirements(new NotDemoCallerRequirement());
    }
}
