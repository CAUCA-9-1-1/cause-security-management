using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Cause.SecurityManagement.Authentication.Antiforgery;
using AwesomeAssertions;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using NUnit.Framework;

namespace Cause.SecurityManagement.Tests.Authentication.Antiforgery
{
    [AuthorizeOrAntiforgery]
    public class TestController : Controller;

    public class AuthorizeOrAntiforgeryAttributeTests
    {
        private const string DesktopUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/604.1";

        [Test]
        public async Task AsAnonymousUserWithToken_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext("", "", true);

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [Test]
        public async Task AsAnonymousUserWithTokenOnMobile_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext("", "", false, true);

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [Test]
        public async Task AsAuthorizeUser_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext("", "Bearer WithToken");

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [Test]
        public async Task AsAuthorizeUserOnIpadWithDesktopUA_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext(headerAuthorization: "Bearer WithToken", userAgent: DesktopUserAgent);

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [Test]
        public async Task AsAnonymousUserWithValidAntiforgeryOnIpadWithDesktopUA_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext(validAntiforgery: true, userAgent: DesktopUserAgent);

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [Test]
        public async Task AsAnonymousUserWithMobileTokensOnIpadWithClientHint_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext(
                validMobileAndToken: true,
                userAgent: DesktopUserAgent,
                clientHintPlatform: "\"iOS\"");

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
        }

        [TestCase("Mozilla/5.0 (Linux; Android 14; Pixel 8)", "", "")]
        [TestCase("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)", "", "")]
        [TestCase("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)", "", "")]
        [TestCase("", "capacitor://localhost", "")]
        [TestCase("", "", "\"Android\"")]
        [TestCase("", "", "\"iOS\"")]
        public async Task AsAnonymousUserWithMobileHeader_WhenAccessController_ShouldRunActionWithoutValidatingAntiforgery(
            string userAgent, string origin, string clientHintPlatform)
        {
            var context = GenerateBasicContext(userAgent: userAgent, origin: origin, clientHintPlatform: clientHintPlatform);

            var actionRuns = await Execute(context);

            context.Result.Should().BeNull();
            actionRuns.Should().Be(1);
            await GetAntiforgery(context).DidNotReceive().ValidateRequestAsync(Arg.Any<HttpContext>());
        }

        [Test]
        public async Task AsEnvironmentIsDev_WhenAccessController_ShouldAccessController()
        {
            var context = GenerateBasicContext("Development");

            var actionRuns = await Execute(context);

            context.Result.Should().Be(null);
            actionRuns.Should().Be(1);
            await GetAntiforgery(context).DidNotReceive().ValidateRequestAsync(Arg.Any<HttpContext>());
        }

        [Test]
        public async Task AsAuthorizeUser_WhenAccessController_ShouldNotValidateAntiforgery()
        {
            var context = GenerateBasicContext("", "Bearer WithToken");

            await Execute(context);

            await GetAntiforgery(context).DidNotReceive().ValidateRequestAsync(Arg.Any<HttpContext>());
        }

        [Test]
        public async Task AsAnonymous_WhenAccessController_ShouldRejectAndNotRunAction()
        {
            var context = GenerateBasicContext();

            var actionRuns = await Execute(context);

            context.Result.Should().NotBeNull().And.BeOfType<UnauthorizedResult>();
            actionRuns.Should().Be(0);
        }

        [Test]
        public async Task AsAnonymous_WhenRejected_ShouldLogInformationWithoutHeaderValues()
        {
            var logger = new FakeLogger();
            var context = GenerateBasicContext(logger: logger, userAgent: DesktopUserAgent);
            context.HttpContext.Request.Headers.Cookie = "session=secret-cookie-value";
            context.HttpContext.Request.Headers["X-CSRF-Token"] = "secret-token-value";

            await Execute(context);

            logger.Entries.Should().ContainSingle(entry => entry.LogLevel == LogLevel.Information);
            logger.Entries.Single().Message.Should().NotContain("secret");
        }

        [Test]
        public async Task AsAnonymous_WhenNoLoggerRegistered_ShouldStillReject()
        {
            var context = GenerateBasicContext();

            var action = () => Execute(context);

            await action.Should().NotThrowAsync();
            context.Result.Should().BeOfType<UnauthorizedResult>();
        }

        [Test]
        public async Task WhenAntiforgeryThrowsUnexpectedException_ShouldPropagateAndNotRunAction()
        {
            var context = GenerateBasicContext(antiforgeryFailure: new InvalidOperationException("antiforgery store unavailable"));

            var action = () => Execute(context);

            await action.Should().ThrowAsync<InvalidOperationException>().WithMessage("antiforgery store unavailable");
        }

        [Test]
        public async Task WhenAntiforgeryThrowsUnexpectedException_ShouldNotSetResult()
        {
            var context = GenerateBasicContext(antiforgeryFailure: new InvalidOperationException("antiforgery store unavailable"));

            try
            {
                await Execute(context);
            }
            catch (InvalidOperationException)
            {
            }

            context.Result.Should().BeNull();
        }

        private static async Task<int> Execute(ActionExecutingContext context)
        {
            var actionRuns = 0;
            var filter = new AuthorizeOrAntiforgeryAttribute();

            await filter.OnActionExecutionAsync(context, () =>
            {
                actionRuns++;
                return Task.FromResult(new ActionExecutedContext(context, new List<IFilterMetadata>(), context.Controller));
            });

            return actionRuns;
        }

        private static IAntiforgery GetAntiforgery(ActionExecutingContext context)
            => context.HttpContext.RequestServices.GetRequiredService<IAntiforgery>();

        private static ActionExecutingContext GenerateBasicContext(
            string environmentName = "",
            string headerAuthorization = "",
            bool validAntiforgery = false,
            bool validMobileAndToken = false,
            string userAgent = "",
            string clientHintPlatform = "",
            string origin = "",
            ILogger<AuthorizeOrAntiforgeryAttribute> logger = null,
            Exception antiforgeryFailure = null)
        {
            var httpContext = GenerateBasicHttpContext(environmentName, validAntiforgery, validMobileAndToken, headerAuthorization, userAgent, clientHintPlatform, origin, logger, antiforgeryFailure);

            return new ActionExecutingContext(
                new ActionContext(
                    httpContext,
                    new RouteData(),
                    new ActionDescriptor(),
                    new ModelStateDictionary()
                ),
                new List<IFilterMetadata>(),
                new Dictionary<string, object>(),
                new TestController()
            );
        }

        private static ClaimsPrincipal GetUser(string headerAuthorization)
        {
            var identity = new ClaimsIdentity([
                new Claim(JwtRegisteredClaimNames.Sid, headerAuthorization)
            ], "basic");
            var claimsPrincipal = new ClaimsPrincipal(identity);

            return claimsPrincipal;
        }

        private static HttpContext GenerateBasicHttpContext(
            string environmentName,
            bool validAntiforgery,
            bool validMobileAndToken,
            string headerAuthorization,
            string userAgent,
            string clientHintPlatform,
            string origin,
            ILogger<AuthorizeOrAntiforgeryAttribute> logger,
            Exception antiforgeryFailure)
        {
            var antiforgery = Substitute.For<IAntiforgery>();

            if (antiforgeryFailure != null)
            {
                antiforgery.ValidateRequestAsync(Arg.Any<HttpContext>()).Returns(Task.FromException(antiforgeryFailure));
            }
            else if (validAntiforgery)
            {
                antiforgery.ValidateRequestAsync(Arg.Any<HttpContext>()).Returns(Task.FromResult(1));
            }
            else
            {
                antiforgery.ValidateRequestAsync(Arg.Any<HttpContext>()).Returns(Task.FromException(new AntiforgeryValidationException("")));
            }

            var authService = Substitute.For<IAuthenticationService>();
            if (!string.IsNullOrEmpty(headerAuthorization))
                authService.AuthenticateAsync(Arg.Any<HttpContext>(), Arg.Any<string>())
                    .Returns(AuthenticateResult.Success(new AuthenticationTicket(GetUser(headerAuthorization), "test")));
            else
                authService.AuthenticateAsync(Arg.Any<HttpContext>(), Arg.Any<string>())
                    .Returns(AuthenticateResult.NoResult());

            var webHostEnvironment = Substitute.For<IWebHostEnvironment>();
            webHostEnvironment.EnvironmentName = environmentName;

            var httpContext = Substitute.For<HttpContext>();
            httpContext.RequestServices.GetService<IAntiforgery>().Returns(antiforgery);
            httpContext.RequestServices.GetService<IAuthenticationService>().Returns(authService);
            httpContext.RequestServices.GetService<IWebHostEnvironment>().Returns(webHostEnvironment);

            if (logger != null)
                httpContext.RequestServices.GetService<ILogger<AuthorizeOrAntiforgeryAttribute>>().Returns(logger);

            if (validMobileAndToken)
            {
                httpContext.Request.Headers.UserAgent = "test mobile iPhone";
                httpContext.Request.Headers["X-CSRF-Cookie"] = "csrf cookie for test";
                httpContext.Request.Headers["X-CSRF-Token"] = "crsf cookie for test";
            }

            if (!string.IsNullOrEmpty(userAgent))
                httpContext.Request.Headers.UserAgent = userAgent;

            if (!string.IsNullOrEmpty(origin))
                httpContext.Request.Headers.Origin = origin;

            if (!string.IsNullOrEmpty(clientHintPlatform))
                httpContext.Request.Headers["Sec-CH-UA-Platform"] = clientHintPlatform;

            return httpContext;
        }

        private sealed class FakeLogger : ILogger<AuthorizeOrAntiforgeryAttribute>
        {
            public List<(LogLevel LogLevel, string Message)> Entries { get; } = [];

            public IDisposable BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception,
                Func<TState, Exception, string> formatter) =>
                Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
