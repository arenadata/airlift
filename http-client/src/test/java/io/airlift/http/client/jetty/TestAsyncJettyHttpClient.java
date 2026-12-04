package io.airlift.http.client.jetty;

import io.airlift.http.client.AbstractHttpClientTest;
import io.airlift.http.client.HttpClient.HttpResponseFuture;
import io.airlift.http.client.HttpClientConfig;
import io.airlift.http.client.Request;
import io.airlift.http.client.ResponseHandler;
import io.airlift.http.client.StatusResponseHandler.StatusResponse;
import io.airlift.http.client.StreamingResponse;
import io.airlift.units.DataSize;
import io.airlift.units.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.Optional;
import java.util.concurrent.CancellationException;

import static io.airlift.http.client.Request.Builder.fromRequest;
import static io.airlift.http.client.StatusResponseHandler.createStatusResponseHandler;
import static io.airlift.units.DataSize.Unit.BYTE;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class TestAsyncJettyHttpClient
        extends AbstractHttpClientTest
{
    @Override
    protected HttpClientConfig createClientConfig()
    {
        return new HttpClientConfig()
                .setHttp2Enabled(false);
    }

    @Override
    public Optional<StreamingResponse> executeStreamingRequest(CloseableTestHttpServer server, Request request)
    {
        return Optional.empty();
    }

    @Override
    public <T, E extends Exception> T executeRequest(JettyHttpClient client, Request request, ResponseHandler<T, E> responseHandler)
            throws E
    {
        return executeAsync(client, request, responseHandler);
    }

    @Override
    public <T, E extends Exception> T executeRequest(CloseableTestHttpServer server, Request request, ResponseHandler<T, E> responseHandler)
            throws Exception
    {
        return executeRequest(server, createClientConfig(), request, responseHandler);
    }

    @Override
    public <T, E extends Exception> T executeRequest(CloseableTestHttpServer server, HttpClientConfig config, Request request, ResponseHandler<T, E> responseHandler)
            throws Exception
    {
        try (JettyHttpClient client = server.createClient(config)) {
            return executeAsync(client, request, responseHandler);
        }
    }

    @Test
    @Timeout(30)
    public void testCancellationDoesNotResetConnections()
            throws Exception
    {
        HttpClientConfig config = createClientConfig()
                .setResetConnectionsOnFailure(true);
        DelayedResponseServlet servlet = new DelayedResponseServlet();
        try (CloseableTestHttpServer server = newServerWithServlet(servlet);
                JettyHttpClient client = server.createClient(proxyConfig(config))) {
            try {
                Request request = remotePortRequest(server, "remotePort=");
                int port = remotePort(executeAsync(client, request, createStatusResponseHandler()));

                HttpResponseFuture<StatusResponse> cancelled = client.executeAsync(heldRequest(server, new Duration(10, SECONDS)), createStatusResponseHandler());
                cancelled.cancel(true);
                assertThatThrownBy(cancelled::get).isInstanceOf(CancellationException.class);

                assertThat(client.getResetCount()).isEqualTo(0);
                if (config.isHttp2Enabled()) {
                    assertThat(remotePort(executeAsync(client, request, createStatusResponseHandler()))).isEqualTo(port);
                }
            }
            finally {
                servlet.release();
            }
        }
    }

    @Test
    @Timeout(30)
    public void testResponseTooLargeDoesNotResetConnections()
            throws Exception
    {
        HttpClientConfig config = createClientConfig()
                .setResetConnectionsOnFailure(true);
        try (CloseableTestHttpServer server = newServer();
                JettyHttpClient client = server.createClient(proxyConfig(config))) {
            Request request = remotePortRequest(server, "remotePort=");
            int port = remotePort(executeAsync(client, request, createStatusResponseHandler()));

            // the limit is not a transport failure, although the exchange fails
            server.servlet().setResponseBody("x".repeat(1000));
            Request tooLargeRequest = fromRequest(request)
                    .setMaxResponseContentLength(DataSize.of(10, BYTE))
                    .build();
            assertThatThrownBy(() -> executeAsync(client, tooLargeRequest, createStatusResponseHandler()))
                    .isInstanceOf(IllegalArgumentException.class);

            assertThat(client.getResetCount()).isEqualTo(0);
            if (config.isHttp2Enabled()) {
                assertThat(remotePort(executeAsync(client, request, createStatusResponseHandler()))).isEqualTo(port);
            }
        }
    }
}
