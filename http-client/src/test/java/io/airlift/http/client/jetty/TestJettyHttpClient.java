package io.airlift.http.client.jetty;

import io.airlift.http.client.AbstractHttpClientTest;
import io.airlift.http.client.HttpClientConfig;
import io.airlift.http.client.Request;
import io.airlift.http.client.ResponseHandler;
import io.airlift.http.client.StreamingResponse;
import org.eclipse.jetty.client.HttpClient;
import org.junit.jupiter.api.Test;

import java.io.EOFException;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.UncheckedIOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeoutException;

import static io.airlift.http.client.jetty.JettyHttpClient.isTransportFailure;
import static org.assertj.core.api.Assertions.assertThat;

public class TestJettyHttpClient
        extends AbstractHttpClientTest
{
    @Override
    protected HttpClientConfig createClientConfig()
    {
        return new HttpClientConfig()
                .setHttp2Enabled(false);
    }

    @Test
    public void testTransportFailurePolicy()
    {
        org.eclipse.jetty.client.Request request = new HttpClient().newRequest("http://example.com");

        // only failures of the communication with the server reset its connections
        assertThat(isTransportFailure(request, new ConnectException())).isTrue();
        assertThat(isTransportFailure(request, new TimeoutException())).isTrue();
        assertThat(isTransportFailure(request, new UncheckedIOException(new EOFException()))).isTrue();
        assertThat(isTransportFailure(request, new RuntimeException(new SocketTimeoutException("read timed out")))).isTrue();

        // not failures of the communication with the server, even when they are IOExceptions
        // the exact class only, a SocketTimeoutException is a transport failure
        assertThat(isTransportFailure(request, new InterruptedIOException())).isFalse();
        assertThat(isTransportFailure(request, new IOException(new InterruptedException()))).isFalse();
        assertThat(isTransportFailure(request, new IOException(new CancellationException()))).isFalse();
        assertThat(isTransportFailure(request, new IOException(RequestCancelledException.INSTANCE))).isFalse();
        assertThat(isTransportFailure(request, new IOException(new RejectedExecutionException()))).isFalse();
        assertThat(isTransportFailure(request, new IOException(new Error()))).isFalse();
        assertThat(isTransportFailure(request, new RuntimeException(new IllegalArgumentException()))).isFalse();
    }

    @Override
    public Optional<StreamingResponse> executeStreamingRequest(CloseableTestHttpServer server, Request request)
    {
        JettyHttpClient client = server.createClient(createClientConfig());
        return Optional.of(new TestingStreamingResponse(() -> client.executeStreaming(request), client));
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
            return client.execute(request, responseHandler);
        }
    }
}
