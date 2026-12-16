package org.payjoindevkit

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PostQuantumTests {
    private fun receiverBuilder(ohttpKeys: ByteArray): ReceiverBuilder =
        ReceiverBuilder(
            "tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4",
            "https://example.com",
            OhttpKeys.decode(ohttpKeys),
        )

    @Test
    fun pqOhttpKeysComeFromAConfigList() {
        assertNull(pqOhttpKeysFromConfigList(ohttpKeysData))
        val pqOhttpKeys = assertNotNull(pqOhttpKeysFromConfigList(configListData))
        assertContentEquals(pqOhttpKeys.encode(), PqOhttpKeys.decode(pqOhttpKeys.encode()).encode())
        // The same list decodes as the directory's classic keys.
        receiverBuilder(configListData)
    }

    @Test
    fun retryCarriesTheError() {
        val pqOhttpKeys = assertNotNull(pqOhttpKeysFromConfigList(configListData))
        val pqBuilder = receiverBuilder(ohttpKeysData).withPostQuantum(pqOhttpKeys)
        val request = pqBuilder.createKeyRequest("https://example.com")
        val step = pqBuilder.processKeyResponse(ByteArray(1), request.clientResponse)
        val retry = assertIs<PqKeyPostStep.Retry>(step)
        assertTrue(retry.inner.isOhttpDecapsulationFailure())
        // The builder is still there to ask again.
        pqBuilder.createKeyRequest("https://example.com")
    }
}
