"""The hybrid CNN + LSTM classifier."""

from tensorflow.keras import Input, Model
from tensorflow.keras.layers import LSTM, Conv1D, Dense, Dropout, Flatten, MaxPooling1D

from . import config


def build_model(n_features):
    inputs = Input(shape=(n_features, 1))
    x = Conv1D(64, 3, activation="relu")(inputs)
    x = MaxPooling1D(2)(x)
    x = Dropout(0.3)(x)
    # Keep every LSTM step: the features are ordered alphabetically, so the last
    # step alone would mostly describe words near the end of the alphabet.
    x = LSTM(16, return_sequences=True)(x)
    x = Flatten()(x)
    x = Dropout(0.3)(x)
    x = Dense(64, activation="relu")(x)
    outputs = Dense(len(config.LABELS), activation="softmax")(x)

    model = Model(inputs, outputs)
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return model
