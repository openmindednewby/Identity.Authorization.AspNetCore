using Microsoft.AspNetCore.Authorization;

namespace Identity.Authorization.AspNetCore;

public sealed class NotDemoCallerAuthorizationHandler : AuthorizationHandler<NotDemoCallerRequirement>
{
    private readonly IDemoCallerCheck _check;

    public NotDemoCallerAuthorizationHandler(IDemoCallerCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        _check = check;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        NotDemoCallerRequirement requirement)
    {
        if (_check.IsDemoOrUnknown(context.User))
        {
            context.Fail(new AuthorizationFailureReason(this, "A demo account cannot do this."));
            return Task.CompletedTask;
        }

        context.Succeed(requirement);
        return Task.CompletedTask;
    }
}
