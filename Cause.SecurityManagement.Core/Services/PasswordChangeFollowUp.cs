using System;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Cause.SecurityManagement.Models;

namespace Cause.SecurityManagement.Core.Services;

internal static class PasswordChangeFollowUp
{
    public static void NotifyUser(IEmailForUserModificationSender emailSender, ILogger logger, User user)
    {
        if (emailSender == null || !user.IsActive)
            return;

        try
        {
            emailSender.SendEmailForModifiedPassword(user.Email);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            (logger ?? NullLogger.Instance).LogError(exception, "The modified password notification could not be sent to user {UserId}. The password change was kept.", user.Id);
        }
    }
}
