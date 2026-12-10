/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.captcha.mgt.internal;

import org.testng.annotations.Test;

import java.awt.image.BufferedImage;
import java.util.HashSet;
import java.util.Set;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;

/**
 * Unit tests for {@link CaptchaGenerator}.
 */
public class CaptchaGeneratorTest {

    @Test
    public void testGenerateTextLengthAndCharacters() {

        for (int i = 0; i < 200; i++) {
            String text = CaptchaGenerator.generateText();
            assertEquals(text.length(), CaptchaGenerator.TEXT_LENGTH);
            for (char c : text.toCharArray()) {
                assertTrue(CaptchaGenerator.CHARACTERS.indexOf(c) >= 0, "Unexpected character: " + c);
            }
        }
    }

    @Test
    public void testGenerateTextIsNotRepeated() {

        Set<String> texts = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            texts.add(CaptchaGenerator.generateText());
        }
        assertTrue(texts.size() > 90, "Generated CAPTCHA texts repeat too often: " + texts.size());
    }

    @Test
    public void testGenerateImage() {

        BufferedImage image = CaptchaGenerator.generateImage(CaptchaGenerator.generateText());
        assertNotNull(image);
        assertEquals(image.getWidth(), CaptchaGenerator.IMAGE_WIDTH);
        assertEquals(image.getHeight(), CaptchaGenerator.IMAGE_HEIGHT);

        boolean hasDarkPixel = false;
        for (int y = 0; y < image.getHeight() && !hasDarkPixel; y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                if ((image.getRGB(x, y) & 0xFF) < 64) {
                    hasDarkPixel = true;
                    break;
                }
            }
        }
        assertTrue(hasDarkPixel, "CAPTCHA image does not contain any rendered text.");
    }

    @Test(expectedExceptions = IllegalArgumentException.class)
    public void testGenerateImageWithEmptyText() {

        CaptchaGenerator.generateImage("");
    }

    @Test(expectedExceptions = IllegalArgumentException.class)
    public void testGenerateImageWithNullText() {

        CaptchaGenerator.generateImage(null);
    }
}
