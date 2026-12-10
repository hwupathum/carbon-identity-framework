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

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.AffineTransform;
import java.awt.geom.CubicCurve2D;
import java.awt.image.BufferedImage;
import java.security.SecureRandom;

/**
 * Generates CAPTCHA challenge text and the distorted image that renders it.
 * All random values are taken from a {@link SecureRandom}, so the challenge text cannot be predicted from
 * previously issued challenges.
 */
public final class CaptchaGenerator {

    static final String CHARACTERS = "abcde2345678gfynmnpwx";
    static final int TEXT_LENGTH = 5;
    static final int IMAGE_WIDTH = 200;
    static final int IMAGE_HEIGHT = 50;

    private static final String[] FONT_NAMES = {"Arial", "Courier"};
    private static final int FONT_SIZE = 40;
    private static final int CHAR_SPACE = 2;
    private static final double MAX_CHAR_ROTATION = 0.3;
    private static final double RIPPLE_AMPLITUDE = 2.5;
    private static final double RIPPLE_PERIOD = 12.0;

    private static final SecureRandom RANDOM = new SecureRandom();

    private CaptchaGenerator() {

    }

    /**
     * Generates a random CAPTCHA challenge text.
     *
     * @return Challenge text of {@value #TEXT_LENGTH} characters.
     */
    public static String generateText() {

        StringBuilder text = new StringBuilder(TEXT_LENGTH);
        for (int i = 0; i < TEXT_LENGTH; i++) {
            text.append(CHARACTERS.charAt(RANDOM.nextInt(CHARACTERS.length())));
        }
        return text.toString();
    }

    /**
     * Renders the given text as a distorted CAPTCHA image.
     *
     * @param text Challenge text to render.
     * @return Rendered image of {@value #IMAGE_WIDTH} x {@value #IMAGE_HEIGHT} pixels.
     */
    public static BufferedImage generateImage(String text) {

        if (text == null || text.isEmpty()) {
            throw new IllegalArgumentException("CAPTCHA text must not be empty.");
        }

        BufferedImage textImage = new BufferedImage(IMAGE_WIDTH, IMAGE_HEIGHT, BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = textImage.createGraphics();
        try {
            graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            graphics.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                    RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            graphics.setPaint(new GradientPaint(0, 0, Color.LIGHT_GRAY, IMAGE_WIDTH, IMAGE_HEIGHT, Color.WHITE));
            graphics.fillRect(0, 0, IMAGE_WIDTH, IMAGE_HEIGHT);
            drawText(graphics, text);
        } finally {
            graphics.dispose();
        }

        BufferedImage image = applyRipple(textImage);
        Graphics2D noiseGraphics = image.createGraphics();
        try {
            noiseGraphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            drawNoise(noiseGraphics);
        } finally {
            noiseGraphics.dispose();
        }
        return image;
    }

    private static void drawText(Graphics2D graphics, String text) {

        graphics.setColor(Color.BLACK);
        Font[] fonts = new Font[text.length()];
        int[] widths = new int[text.length()];
        int totalWidth = 0;
        for (int i = 0; i < text.length(); i++) {
            fonts[i] = new Font(FONT_NAMES[RANDOM.nextInt(FONT_NAMES.length)], Font.BOLD, FONT_SIZE);
            widths[i] = graphics.getFontMetrics(fonts[i]).charWidth(text.charAt(i));
            totalWidth += widths[i] + CHAR_SPACE;
        }

        int x = Math.max(0, (IMAGE_WIDTH - totalWidth) / 2);
        int baseline = (IMAGE_HEIGHT + FONT_SIZE) / 2 - 5;
        AffineTransform original = graphics.getTransform();
        for (int i = 0; i < text.length(); i++) {
            double rotation = (RANDOM.nextDouble() * 2 - 1) * MAX_CHAR_ROTATION;
            int y = baseline + RANDOM.nextInt(7) - 3;
            graphics.setFont(fonts[i]);
            graphics.rotate(rotation, x + widths[i] / 2.0, y - FONT_SIZE / 3.0);
            graphics.drawString(String.valueOf(text.charAt(i)), x, y);
            graphics.setTransform(original);
            x += widths[i] + CHAR_SPACE;
        }
    }

    private static BufferedImage applyRipple(BufferedImage source) {

        BufferedImage target = new BufferedImage(IMAGE_WIDTH, IMAGE_HEIGHT, BufferedImage.TYPE_INT_RGB);
        double phaseX = RANDOM.nextDouble() * 2 * Math.PI;
        double phaseY = RANDOM.nextDouble() * 2 * Math.PI;
        for (int y = 0; y < IMAGE_HEIGHT; y++) {
            for (int x = 0; x < IMAGE_WIDTH; x++) {
                int sourceX = clamp((int) Math.round(x + RIPPLE_AMPLITUDE * Math.sin(y / RIPPLE_PERIOD + phaseX)),
                        IMAGE_WIDTH);
                int sourceY = clamp((int) Math.round(y + RIPPLE_AMPLITUDE * Math.sin(x / RIPPLE_PERIOD + phaseY)),
                        IMAGE_HEIGHT);
                target.setRGB(x, y, source.getRGB(sourceX, sourceY));
            }
        }
        return target;
    }

    private static void drawNoise(Graphics2D graphics) {

        graphics.setColor(Color.BLACK);
        graphics.setStroke(new BasicStroke(1.5f));
        float startY = IMAGE_HEIGHT * (0.25f + RANDOM.nextFloat() * 0.5f);
        float endY = IMAGE_HEIGHT * (0.25f + RANDOM.nextFloat() * 0.5f);
        graphics.draw(new CubicCurve2D.Float(0, startY,
                IMAGE_WIDTH * 0.33f, RANDOM.nextFloat() * IMAGE_HEIGHT,
                IMAGE_WIDTH * 0.66f, RANDOM.nextFloat() * IMAGE_HEIGHT,
                IMAGE_WIDTH, endY));
    }

    private static int clamp(int value, int limit) {

        return Math.max(0, Math.min(limit - 1, value));
    }
}
