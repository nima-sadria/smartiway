---
version: alpha
name: SmartiWay
description: A local-first proxy administration panel organized around live service state.
colors:
  dark-background: "#11171c"
  dark-surface: "#192126"
  dark-accent: "#83dbc4"
  light-background: "#f0f4f3"
  light-surface: "#ffffff"
  light-accent: "#106857"
typography:
  sans:
    fontFamily: "system-ui, sans-serif"
  mono:
    fontFamily: "ui-monospace, monospace"
rounded:
  DEFAULT: "0.4rem"
spacing:
  page-max: "76rem"
components:
  action: {}
  service-card: {}
  dialog: {}
---

# SmartiWay Design System

## Overview

The panel is a compact service console for operators who monitor connectivity and manage accounts. The service row shows observed status and configured ports. One surface and one accent carry most of the interface. The English UI uses plain action labels and reserves monospace for hosts, endpoints and configuration.

## Colors

The `--panel-*` variables in [static/style.css](static/style.css) own runtime light and dark colors. Text labels accompany status colors. The selected theme applies to the login page and dashboard and persists after navigation.

## Typography

System sans-serif serves controls and headings. Hosts and configuration use system monospace. Long hosts wrap so they remain readable without hovering.

## Layout

Navigation wraps on narrow viewports. Overview metrics and service cards reflow with the viewport. The dashboard uses document scrolling and dialogs scroll internally when needed.

## Components

Native buttons and fields retain keyboard operation. The shared dialog and toast code lives in [static/app.js](static/app.js). Dialogs restore focus to the triggering control. Missing service data uses an unavailable state. User search and sort reuse the existing controls and the user routes own account changes.
